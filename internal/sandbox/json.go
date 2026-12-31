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

// capture runs something that writes to two files, and keeps the start and the end of each.
func capture(run func(stdout, stderr *os.File) error) (parts [2]*shortened, full *fullOutput, err error) {
	full = &fullOutput{}
	var to [2]*os.File
	var reading sync.WaitGroup
	for i := range parts {
		r, w, err := os.Pipe()
		if err != nil {
			return parts, full, err
		}
		s := &shortened{full: full}
		parts[i], to[i] = s, w
		reading.Go(func() {
			io.Copy(s, r)
			r.Close()
		})
	}
	err = run(to[0], to[1])
	for _, w := range to {
		w.Close()
	}
	reading.Wait()
	return parts, full, err
}

func addOutput(res *protocol.Result, parts [2]*shortened, full *fullOutput) {
	see := full.keep(res.Run)
	if parts[1] == nil {
		return
	}
	res.Stdout, res.Stderr = parts[0].text(see), parts[1].text(see)
	if parts[0].cut() || parts[1].cut() {
		res.Cut = &protocol.CutOutput{Stdout: parts[0].total, Stderr: parts[1].total, See: see}
	}
}

func printJSON(res *protocol.Result) error {
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	return e.Encode(res)
}

// networkText names what a sandbox can reach.
func networkText(o *options.Options) string {
	if o.Net != "list" {
		return o.Net
	}
	var names []string
	for _, d := range o.Allow {
		names = append(names, d.String())
	}
	names = append(names, o.GatewayText...)
	return "only " + strings.Join(names, ", ")
}

// RunJSON does the same and describes the run in one JSON object.
func RunJSON(o *options.Options) (code int, err error) {
	code = 125
	var took time.Duration
	parts, full, err := capture(func(out, errs *os.File) (err error) {
		o.Capture = [2]*os.File{out, errs}
		began := time.Now()
		code, err = RunAny(o)
		took = time.Since(began)
		return err
	})
	res := &protocol.Result{Ended: protocol.EndBox, Network: networkText(o)}
	if o.ID != "" {
		if herr := readResult(res, o.ID, &took); herr != nil && err == nil {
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
	addOutput(res, parts, full)
	return code, printJSON(res)
}

// readResult takes from the history what the run did.
func readResult(res *protocol.Result, id string, took *time.Duration) error {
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
		switch e.Type {
		case "exec":
			if began == 0 {
				began = e.Time
			}
		case "file":
			res.Files = append(res.Files, protocol.SavedFile{Name: e.Name, Size: e.Count})
		case "end":
			if e.Why != "" {
				res.Ended = e.Why
			}
			res.ExitCode, res.Message, res.MemoryMB = e.Code, e.Result, (e.Memory+1<<19)>>20
			if began != 0 {
				*took = time.Duration(e.Time - began)
			}
		default:
			addEvent(res, e)
		}
	}
	if len(res.Blocked) > 0 {
		res.Message += blockedText
	}
	return nil
}

const blockedText = "; some places are blocked by this sandbox's rules, so trying them again will not help"

// addEvent adds what a program should know about one event.
func addEvent(res *protocol.Result, e protocol.Event) {
	note := func(list *[]string, text string) {
		if len(*list) < maxListed && !slices.Contains(*list, text) {
			*list = append(*list, text)
		}
	}
	switch e.Type {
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
	}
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
