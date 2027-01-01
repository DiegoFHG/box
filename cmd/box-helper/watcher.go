// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/DiegoFHG/box/internal/drop"
	"github.com/DiegoFHG/box/internal/protocol"
)

// watch is the watcher process. File 3 is the event socket, 4 the history, 5 the guard, 6 the pipe to
// box, 7 the firewall log.
func watch(args []string) error {
	if len(args) != 1 {
		return errors.New("watch is started by box itself")
	}
	if err := drop.Privileges(32); err != nil {
		return fmt.Errorf("watcher: %w", err)
	}
	var conf protocol.WatchConfig
	if err := json.Unmarshal([]byte(args[0]), &conf); err != nil {
		return fmt.Errorf("watcher: %w", err)
	}
	debug.SetMemoryLimit(64 << 20)
	w := &watcher{out: bufio.NewWriterSize(os.NewFile(4, "history"), 256<<10), seen: map[string]int64{}, online: conf.Resolver != "", resolver: conf.Resolver, moved: conf.Moved, files: conf.Files}
	in := make(chan protocol.Event, 8192)
	j := &judge{WatchConfig: conf, guard: os.NewFile(5, "guard"), in: in}
	w.judge = j
	done := make(chan error, 1)
	if w.online {
		go readFirewall(7, j)
	}
	go func() { done <- readSandbox(3, j) }()
	life := time.NewTicker(protocol.Heartbeat)
	var tick <-chan time.Time // only while something waits for its other half
	for {
		if tick == nil && len(w.asked)+len(w.decided) > 0 {
			tick = time.After(50 * time.Millisecond)
		}
		select {
		case e := <-in:
			w.take(e)
			if len(in) == 0 {
				if err := w.out.Flush(); err != nil {
					return fmt.Errorf("watcher: %w", err)
				}
			}
		case <-tick:
			tick = nil
			w.settle(false)
			if err := w.out.Flush(); err != nil {
				return fmt.Errorf("watcher: %w", err)
			}
		case <-life.C:
			j.guard.Write([]byte{byte(protocol.RuleNone)})
		case err := <-done:
			if err == nil && !j.own159 {
				j.guard.Write([]byte{byte(protocol.StreamCut)})
			}
			if err == nil {
				j.guard.Write([]byte{byte(protocol.StreamEnded)})
			}
			if w.online {
				time.Sleep(20 * time.Millisecond) // the firewall's last lines
			}
			for len(in) > 0 {
				w.take(<-in)
			}
			w.settle(true)
			if w.skipped > 0 {
				w.used = 0
				w.write(protocol.Event{Time: time.Now().UnixNano(), Type: "lost", Name: "a full history", Count: w.skipped})
			}
			return errors.Join(err, w.out.Flush())
		}
	}
}

type watcher struct {
	judge    *judge
	out      *bufio.Writer
	used     int
	skipped  uint64
	online   bool
	files    bool // --trace-files: keep ordinary opens, not only the suspicious ones
	resolver string
	moved    map[string]string
	// Connections wait briefly here so that gVisor's half (which program) and the firewall's half
	// (what was decided) become one line.
	asked, decided []protocol.Event
	seen           map[string]int64
}

const pairWait = int64(300 * time.Millisecond)

func (w *watcher) write(e protocol.Event) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	if w.used >= protocol.MaxHistory {
		w.skipped++
		return
	}
	if w.used += len(b) + 1; w.used >= protocol.MaxHistory {
		w.skipped++
		if w.judge.Kill[protocol.RuleFull] {
			w.judge.kill(protocol.RuleFull) // the end of the run names the rule, as the history has no room left
		}
		b, _ = json.Marshal(protocol.Event{Time: e.Time, Type: "full", Name: "events"})
	}
	w.out.Write(append(b, '\n'))
}

func (w *watcher) take(e protocol.Event) {
	switch {
	case e.Type == "connect" && !w.online:
		e.Result = "blocked, network is off"
		w.write(e)
	case e.Type == "connect":
		if e.Addr == w.resolver {
			return // recorded as a lookup
		}
		if i := match(w.decided, e.Addr); i >= 0 {
			e.Proto, e.Result = w.decided[i].Proto, w.decided[i].Result
			w.decided = append(w.decided[:i], w.decided[i+1:]...)
			w.write(e)
			return
		}
		w.asked = append(w.asked, e)
	case e.Type == "open" && !w.files:
		return // opens are watched only to catch /proc/<pid>/mem; without --trace-files they are not kept
	case e.Type == "firewall":
		if a := w.moved[e.Addr]; a != "" {
			e.Addr = a
		}
		// Name holds the source port: retries and later packets of the same flow are one attempt.
		key := e.Proto + e.Name + e.Addr
		if last, ok := w.seen[key]; ok && e.Time-last < int64(time.Minute) {
			w.seen[key] = e.Time
			return
		}
		if len(w.seen) > 4096 {
			clear(w.seen)
		}
		w.seen[key] = e.Time
		e.Type, e.Name = "connect", ""
		if i := match(w.asked, e.Addr); i >= 0 {
			a := w.asked[i]
			a.Proto, a.Result = e.Proto, e.Result
			w.asked = append(w.asked[:i], w.asked[i+1:]...)
			w.write(a)
			return
		}
		w.decided = append(w.decided, e)
	default:
		w.write(e)
	}
	if len(w.asked)+len(w.decided) > 1024 {
		w.settle(true)
	}
}

func match(list []protocol.Event, addr string) int {
	for i, e := range list {
		if e.Addr == addr {
			return i
		}
	}
	return -1
}

func (w *watcher) settle(all bool) {
	old := time.Now().UnixNano() - pairWait
	flush := func(list []protocol.Event, result string) []protocol.Event {
		n := 0
		for n < len(list) && (all || list[n].Time < old) {
			if result != "" {
				list[n].Result = result
			}
			w.write(list[n])
			n++
		}
		return list[n:]
	}
	w.asked = flush(w.asked, "nothing sent")
	w.decided = flush(w.decided, "")
}
