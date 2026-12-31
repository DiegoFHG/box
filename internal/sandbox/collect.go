// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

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
		go func() {
			defer close(c.done)
			c.err = c.save(r)
			io.Copy(io.Discard, r)
		}()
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

func (c *collector) save(r io.Reader) error {
	space := int64(protocol.MaxFileBytes)
	for {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return errors.New("the list of files broke off")
		}
		n := binary.BigEndian.Uint32(size[:])
		if n > 64<<10 {
			return errors.New("the list of files is damaged")
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return errors.New("the list of files broke off")
		}
		var h protocol.FileHeader
		if err := json.Unmarshal(b, &h); err != nil {
			return errors.New("the list of files is damaged")
		}
		if h.Name == "" {
			c.left += max(0, h.Size)
			return nil
		}
		if space -= h.Size; h.Size < 0 || space < 0 || len(c.saved) >= protocol.MaxFiles || !filepath.IsLocal(h.Name) || filepath.Clean(h.Name) != h.Name || h.Name == "." {
			return errors.New("the list of files is damaged")
		}
		if err := c.file(h, r); err != nil {
			return err
		}
		c.saved = append(c.saved, h)
	}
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
