// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/DiegoFHG/box/internal/files"
	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/protocol"
)

// A function with --out sends its files at the end of its output, because it shares no folder with the server.
// The collector passes the output on until the mark that box chose for this run, and saves what follows.
// All of it comes from the sandbox, so the program can send whatever it likes here. It can only ever make
// new, ordinary files inside the one folder, which was empty.
type collector struct {
	mark  string
	to    io.Writer
	held  []byte         // output that may be the start of the mark
	files *io.PipeWriter // once the mark has come
	done  chan struct{}
	root  *os.Root
	large bool // for packages
	uid   int
	gid   int

	saved []protocol.FileHeader
	left  int64 // files that were not handed back
	err   error
}

func newCollector(folder string, to io.Writer) (*collector, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, fmt.Errorf("--out: %w", err)
	}
	c := &collector{to: to, root: root, done: make(chan struct{})}
	if st, err := root.Stat("."); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			c.uid, c.gid = int(s.Uid), int(s.Gid)
		}
	}
	b := make([]byte, 24)
	rand.Read(b)
	c.mark = hex.EncodeToString(b)
	return c, nil
}

func (c *collector) Write(b []byte) (int, error) {
	if c.files != nil {
		return c.files.Write(b)
	}
	all := append(c.held, b...)
	if i := bytes.Index(all, []byte(c.mark)); i >= 0 {
		c.held = nil
		if _, err := c.to.Write(all[:i]); err != nil {
			return 0, err
		}
		r, w := io.Pipe()
		c.files = w
		go c.read(r)
		if _, err := w.Write(all[i+len(c.mark):]); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	keep := 0
	for n := min(len(all), len(c.mark)-1); n > 0; n-- {
		if bytes.HasSuffix(all, []byte(c.mark[:n])) {
			keep = n
			break
		}
	}
	if _, err := c.to.Write(all[:len(all)-keep]); err != nil {
		return 0, err
	}
	c.held = bytes.Clone(all[len(all)-keep:])
	return len(b), nil
}

// read takes the stream of files, and then whatever else comes until its end.
func (c *collector) read(r io.Reader) {
	defer close(c.done)
	c.err = c.save(r)
	io.Copy(io.Discard, r)
}

func (c *collector) save(r io.Reader) (err error) {
	limits := protocol.OutFiles
	if c.large {
		limits = protocol.LargeFiles
	}
	c.left, err = files.Receive(r, limits, func(h protocol.FileHeader, from io.Reader) error {
		if err := c.file(h, from); err != nil {
			return err
		}
		c.saved = append(c.saved, h)
		return nil
	})
	return err
}

func (c *collector) file(h protocol.FileHeader, r io.Reader) error {
	for i, ch := range h.Name { // the folders on the way
		if ch == '/' {
			if err := c.root.Mkdir(h.Name[:i], 0o755); err == nil {
				c.root.Lchown(h.Name[:i], c.uid, c.gid)
			} else if !errors.Is(err, os.ErrExist) {
				return err
			}
		}
	}
	if h.Link != "" { // only for packages, whose folder nothing on this server uses
		return c.root.Symlink(h.Link, h.Name)
	}
	mode := os.FileMode(0o644)
	if h.Run {
		mode = 0o755
	}
	f, err := c.root.OpenFile(h.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.CopyN(f, r, h.Size)
	return errors.Join(err, f.Chown(c.uid, c.gid), f.Close())
}

// finish is called once the sandbox has written everything.
func (c *collector) finish(hist *history.Record, messages io.Writer) {
	defer c.root.Close()
	if c.files == nil {
		c.to.Write(c.held)
		c.err = errors.New("the run ended before it could hand back its files")
	} else {
		c.files.Close()
		<-c.done
	}
	for _, h := range c.saved {
		if c.large {
			break // too many to list
		}
		hist.Add(protocol.Event{Type: "file", Name: h.Name, Count: uint64(h.Size)})
	}
	say := func(text string) {
		hist.Add(protocol.Event{Type: "alert", Result: text})
		fmt.Fprintln(messages, "box:", text)
	}
	if c.err != nil {
		say("--out: " + c.err.Error())
	}
	if c.left > 0 {
		say(fmt.Sprintf("--out: %d were not handed back: only ordinary files are, at most %d and %d MB", c.left, protocol.MaxFiles, protocol.MaxFileBytes>>20))
	}
}
