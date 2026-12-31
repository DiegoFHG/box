// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package history records what each run did, and finds runs again.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

const LogDir = "/var/lib/box/logs"

func LogPath(id string) string { return filepath.Join(LogDir, id+".log") }

const (
	historyDir = "/var/lib/box/history"
	keepRuns   = 200
	keepBytes  = 2 << 30
)

func Path(id string) string { return filepath.Join(historyDir, id+".jsonl") }

// UnusedPath is where the history of a ready sandbox waits. It counts as a run once it is renamed.
func UnusedPath(id string) string { return filepath.Join(historyDir, id+".unused") }

// Record is box's own side of a history. Every line is one append, so it can share the file with the watcher.
type Record struct {
	mu   sync.Mutex
	F    *os.File
	used int
}

func Open(path string, create bool) (*Record, error) {
	flags := os.O_WRONLY | os.O_APPEND
	if create {
		if err := os.MkdirAll(historyDir, 0o700); err != nil {
			return nil, err
		}
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	return &Record{F: f}, nil
}

func (r *Record) Add(e protocol.Event) error {
	e.Time = time.Now().UnixNano()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Type == "lookup" || e.Type == "request" {
		if r.used >= protocol.MaxLookups {
			return nil
		}
		if r.used += len(b) + 1; r.used >= protocol.MaxLookups {
			b, _ = json.Marshal(protocol.Event{Time: e.Time, Type: "full", Name: "lookups and requests"})
		}
	}
	_, err = r.F.Write(append(b, '\n'))
	return err
}

// Finish waits for the watcher to write what it still holds, then adds the last line.
func Finish(id string, end protocol.Event) error {
	r, err := Open(Path(id), false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.F.Close()
	for i := 0; i < 3000; i++ { // the watcher holds a shared lock while it runs
		if unix.Flock(int(r.F.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if last, err := LastEvent(Path(id)); err == nil && last.Type == "end" {
		return nil
	}
	end.Type = "end"
	return r.Add(end)
}

func LastEvent(path string) (e protocol.Event, err error) {
	f, err := os.Open(path)
	if err != nil {
		return e, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return e, err
	}
	b := make([]byte, min(st.Size(), 64<<10))
	if _, err := f.ReadAt(b, st.Size()-int64(len(b))); err != nil && err != io.EOF {
		return e, err
	}
	text := strings.TrimRight(string(b), "\n")
	return e, json.Unmarshal([]byte(text[strings.LastIndexByte(text, '\n')+1:]), &e)
}

func FirstEvent(path string) (e protocol.Event, err error) {
	f, err := os.Open(path)
	if err != nil {
		return e, err
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadBytes('\n')
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(line, &e)
}

// Prune drops the oldest finished histories.
func Prune() error {
	runs, err := Runs()
	if err != nil {
		return err
	}
	var total int64
	for i, r := range runs {
		if total += r.size; (i >= keepRuns || total > keepBytes) && !state.Alive(r.ID) {
			if rerr := os.Remove(Path(r.ID)); !errors.Is(rerr, os.ErrNotExist) { // another box may have been first
				err = errors.Join(err, rerr)
			}
			os.Remove(LogPath(r.ID))
			os.Remove(LogPath(r.ID) + ".1")
			more, _ := filepath.Glob(filepath.Join(LogDir, r.ID+"-*")) // of the commands of a session
			for _, p := range more {
				os.Remove(p)
			}
		}
	}
	return err
}

// Printable makes text from a sandbox safe to show: no control codes can reach the terminal.
func Printable(s string, quote bool) string {
	q := strconv.QuoteToASCII(s)
	if q[1:len(q)-1] == s && (!quote || s != "" && !strings.ContainsAny(s, " '`$&|;<>()*?")) {
		return s
	}
	if !quote {
		return q[1 : len(q)-1]
	}
	return q
}
