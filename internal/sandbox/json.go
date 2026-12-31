// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

const (
	keepStart = 10 << 10 // of output, and as much of errors
	keepEnd   = 10 << 10
	maxListed = 50 // blocked places
)

// result is what --json prints. Everything the program can influence is in stdout, stderr, blocked and files.
type result struct {
	Run      string          `json:"run,omitempty"`
	Ended    protocol.Ending `json:"ended"`
	ExitCode *int            `json:"exit_code"` // null if the program did not end by itself
	Message  string          `json:"message"`
	Stdout   string          `json:"stdout"`
	Stderr   string          `json:"stderr"`
	Cut      *cutOutput      `json:"output_cut,omitempty"`
	Seconds  float64         `json:"seconds"`
	MemoryMB int64           `json:"peak_memory_mb,omitempty"`
	Network  string          `json:"network"`
	Blocked  []string        `json:"blocked,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
	Files    []savedFile     `json:"files,omitempty"`
}

type cutOutput struct {
	Stdout int64  `json:"stdout_bytes"`
	Stderr int64  `json:"stderr_bytes"`
	See    string `json:"see,omitempty"`
}

type savedFile struct {
	Name string `json:"name"`
	Size uint64 `json:"bytes"`
}

// RunAny uses a ready sandbox if there is one, and otherwise starts its own.
func RunAny(o *options.Options) (int, error) {
	if err := PackOptions(o); err != nil {
		return 125, err
	}
	if CanUseReady(o) && os.Geteuid() == 0 {
		if code, used := RunReady(o); used {
			return code, nil
		}
	}
	return Run(o)
}

// RunJSON does the same and describes the run in one JSON object.
func RunJSON(o *options.Options) (int, error) {
	full := &fullOutput{}
	var parts [2]*shortened
	var reading sync.WaitGroup
	for i := range parts {
		r, w, err := os.Pipe()
		if err != nil {
			return 125, err
		}
		s := &shortened{full: full}
		parts[i], o.Capture[i] = s, w
		reading.Go(func() {
			io.Copy(s, r)
			r.Close()
		})
	}
	began := time.Now()
	code, err := RunAny(o)
	took := time.Since(began)
	for _, w := range o.Capture {
		w.Close()
	}
	reading.Wait()

	res := &result{Ended: protocol.EndBox, Network: o.Net}
	if o.Net == "list" {
		var names []string
		for _, d := range o.Allow {
			names = append(names, d.String())
		}
		res.Network = "only " + strings.Join(names, ", ")
	}
	if o.ID != "" {
		if herr := res.read(o.ID, &took); herr != nil && err == nil {
			err = herr
		}
	}
	if err != nil {
		res.Message = err.Error()
	}
	if res.Ended != protocol.EndFinished {
		res.ExitCode = nil
	}
	res.Seconds = float64(took.Milliseconds()) / 1000
	see := full.keep(res.Run)
	res.Stdout, res.Stderr = parts[0].text(see), parts[1].text(see)
	if parts[0].cut() || parts[1].cut() {
		res.Cut = &cutOutput{parts[0].total, parts[1].total, see}
	}
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	return code, e.Encode(res)
}

// read takes from the history what the run did.
func (res *result) read(id string, took *time.Duration) error {
	f, err := os.Open(history.Path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil // it never got that far
	}
	if err != nil {
		return err
	}
	defer f.Close()
	res.Run = id
	var began int64
	in := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			break
		}
		var e protocol.Event
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		note := func(list *[]string, text string) {
			if len(*list) < maxListed && !slices.Contains(*list, text) {
				*list = append(*list, text)
			}
		}
		switch e.Type {
		case "exec":
			if began == 0 {
				began = e.Time
			}
		case "connect":
			if strings.HasPrefix(e.Result, "blocked") {
				note(&res.Blocked, e.Addr+": "+e.Result)
			}
		case "lookup":
			if why, refused := strings.CutPrefix(e.Result, "refused: "); refused && why != "record type" {
				note(&res.Blocked, e.Name+": "+why)
			}
		case "alert":
			note(&res.Warnings, e.Result)
		case "file":
			res.Files = append(res.Files, savedFile{e.Name, e.Count})
		case "end":
			if e.Why != "" {
				res.Ended = e.Why
			}
			res.ExitCode, res.Message, res.MemoryMB = e.Code, e.Result, (e.Memory+1<<19)>>20
			if began != 0 {
				*took = time.Duration(e.Time - began)
			}
		}
	}
	if len(res.Blocked) > 0 {
		res.Message += "; some places are blocked by this sandbox's rules, so trying them again will not help"
	}
	return nil
}

// shortened keeps the start and the end of what is written to it.
type shortened struct {
	full       *fullOutput
	total      int64
	start, end []byte
}

func (s *shortened) cut() bool { return s.total > keepStart+keepEnd }

func (s *shortened) Write(b []byte) (int, error) {
	n := len(b)
	if !s.cut() && s.total+int64(n) > keepStart+keepEnd {
		s.full.write(s.start)
		s.full.write(s.end)
	}
	s.total += int64(n)
	if s.cut() {
		s.full.write(b)
	}
	take := min(n, keepStart-len(s.start))
	s.start = append(s.start, b[:take]...)
	b = b[take:]
	if len(b) >= keepEnd {
		s.end = append(s.end[:0], b[len(b)-keepEnd:]...)
	} else {
		if over := len(s.end) + len(b) - keepEnd; over > 0 {
			s.end = s.end[:copy(s.end, s.end[over:])]
		}
		s.end = append(s.end, b...)
	}
	return n, nil
}

func (s *shortened) text(see string) string {
	if !s.cut() {
		return strings.ToValidUTF8(string(s.start)+string(s.end), "\ufffd")
	}
	if see != "" {
		see = "; for more: " + see
	}
	return strings.ToValidUTF8(string(s.start), "\ufffd") +
		fmt.Sprintf("\n[... %d bytes left out%s ...]\n", s.total-keepStart-keepEnd, see) +
		strings.ToValidUTF8(string(s.end), "\ufffd")
}

// fullOutput saves output that is too long for the result, where "box logs" finds it.
type fullOutput struct {
	mu  sync.Mutex
	log *logFile
	bad bool
}

func (f *fullOutput) write(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bad || len(b) == 0 {
		return
	}
	var err error
	if f.log == nil {
		old, _ := filepath.Glob(filepath.Join(history.LogDir, "new-*")) // left by a box that was stopped
		for _, p := range old {
			if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) > time.Hour {
				os.Remove(p)
			}
		}
		f.log, err = openLog("new-" + state.NewID()) // the run may not have a number yet
	}
	if err == nil {
		_, err = f.log.Write(b)
	}
	f.bad = err != nil // the run goes on without it
}

// keep gives the file the run's number, and returns the command that shows it.
func (f *fullOutput) keep(id string) string {
	if f.log == nil {
		return ""
	}
	f.log.f.Close()
	if f.bad || id == "" {
		os.Remove(f.log.path)
		os.Remove(f.log.path + ".1")
		return ""
	}
	os.Rename(f.log.path+".1", history.LogPath(id)+".1")
	if os.Rename(f.log.path, history.LogPath(id)) != nil {
		return ""
	}
	return "box logs " + id
}

// memoryPeak finds where Linux counts the memory of a sandbox. The function it returns reads the highest value.
func memoryPeak(pid int) func() int64 {
	none := func() int64 { return 0 }
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return none
	}
	for line := range strings.Lines(string(b)) {
		p := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(p) != 3 {
			continue
		}
		file := ""
		if p[1] == "" {
			file = filepath.Join("/sys/fs/cgroup", p[2], "memory.peak")
		} else if slices.Contains(strings.Split(p[1], ","), "memory") {
			file = filepath.Join("/sys/fs/cgroup/memory", p[2], "memory.max_usage_in_bytes")
		}
		if _, err := os.Stat(file); file == "" || err != nil {
			continue
		}
		return func() int64 {
			b, err := os.ReadFile(file)
			if err != nil {
				return 0
			}
			n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			return n
		}
	}
	return none
}
