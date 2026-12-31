// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/state"
)

func logs(args []string) (int, error) {
	follow, want := false, ""
	for _, a := range args {
		switch {
		case a == "-f":
			follow = true
		case strings.HasPrefix(a, "-") || want != "":
			return 2, fmt.Errorf("unexpected %q; use: box logs [-f] RUN", a)
		default:
			want = a
		}
	}
	if want == "" {
		return 2, errors.New("use: box logs [-f] RUN")
	}
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	id, err := history.Find(want)
	if err != nil {
		return 1, err
	}
	var out io.Writer = os.Stdout
	if _, err := unix.IoctlGetTermios(1, unix.TCGETS); err == nil {
		out = &plainText{w: out}
	}
	f, err := os.Open(history.LogPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return 1, fmt.Errorf("%s has no saved output; it is saved for background runs (-d), and with --json when it was cut", want)
	}
	if err != nil {
		return 125, err
	}
	if old, err := os.Open(history.LogPath(id) + ".1"); err == nil {
		io.Copy(out, old)
		old.Close()
	}
	for {
		running := state.Alive(id)
		if _, err := io.Copy(out, f); err != nil {
			return 125, err
		}
		if !follow || !running {
			return 0, nil
		}
		if now, err := os.Stat(history.LogPath(id)); err == nil {
			if st, err := f.Stat(); err == nil && !os.SameFile(now, st) { // a new file has begun
				io.Copy(out, f)
				f.Close()
				if f, err = os.Open(history.LogPath(id)); err != nil {
					return 125, err
				}
				continue
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// plainText keeps saved output from controlling the terminal of whoever reads it later. Colours still work.
type plainText struct {
	w    io.Writer
	held []byte // the start of an escape sequence
}

var colour = regexp.MustCompile(`^\x1b\[[0-9;]*m$`)

func (p *plainText) Write(b []byte) (int, error) {
	out := bufio.NewWriter(p.w)
	for _, c := range b {
		if len(p.held) > 0 {
			p.held = append(p.held, c)
			switch {
			case len(p.held) == 2 && c == '[', len(p.held) > 2 && len(p.held) < 24 && (c == ';' || c >= '0' && c <= '9'):
				continue
			case colour.Match(p.held):
				out.Write(p.held)
			default:
				out.WriteString(history.Printable(string(p.held), false))
			}
			p.held = nil
			continue
		}
		switch {
		case c == 0x1b:
			p.held = append(p.held, c)
		case c < 0x20 && c != '\n' && c != '\t' && c != '\r', c == 0x7f:
			fmt.Fprintf(out, `\x%02x`, c)
		default:
			out.WriteByte(c)
		}
	}
	return len(b), out.Flush()
}
