// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/drop"
	"github.com/DiegoFHG/box/internal/protocol"
)

func runGuard() error {
	if err := drop.Privileges(32, unix.CAP_KILL); err != nil {
		return fmt.Errorf("guard: %w", err)
	}
	const control, reports = 3, 4
	sandbox, last := -1, time.Now()
	ended := func(wait int) bool {
		n, _ := unix.Poll([]unix.PollFd{{Fd: int32(sandbox), Events: unix.POLLIN}}, wait)
		return n > 0
	}
	kill := func(r protocol.Rule) {
		if sandbox >= 0 {
			if err := unix.PidfdSendSignal(sandbox, unix.SIGKILL, nil, 0); err != nil && err != unix.ESRCH {
				fmt.Fprintf(os.Stderr, "box: guard could not kill the sandbox: %v\r\n", err)
				os.Exit(1) // box takes over
			}
		}
		os.Exit(protocol.GuardBase + int(r))
	}
	var verdict protocol.Rule
	var diedAt, endedAt time.Time
	closed, cut := false, 0
	buf := make([]byte, 256)
	for {
		p := []unix.PollFd{{Fd: reports, Events: unix.POLLIN}, {Fd: control, Events: unix.POLLIN}, {Fd: int32(sandbox), Events: unix.POLLIN}}
		if !diedAt.IsZero() {
			p[2].Fd = -1
		}
		if closed {
			p[0].Fd = -1
		}
		if _, err := unix.Poll(p, 250); err != nil && err != unix.EINTR {
			return err
		}
		if p[0].Revents != 0 {
			n, err := unix.Read(reports, buf)
			if n > 0 {
				last = time.Now()
				for _, b := range buf[:n] {
					switch r := protocol.Rule(b); {
					case r == protocol.StreamCut:
						cut = protocol.CutCode
					case r == protocol.StreamEnded && endedAt.IsZero():
						endedAt = last
					case r > protocol.RuleNone && r < protocol.RuleEnd && verdict == 0:
						verdict = r
					}
				}
			} else if err != unix.EINTR && verdict == 0 {
				closed = true
				if endedAt.IsZero() && !(sandbox >= 0 && ended(5)) {
					verdict = protocol.RuleWatcherGone
				}
			}
		}
		if verdict == 0 && diedAt.IsZero() {
			if endedAt.IsZero() && time.Since(last) > protocol.HungAfter {
				verdict = protocol.RuleWatcherHung
			}
			if !endedAt.IsZero() && time.Since(endedAt) > protocol.ExitWithin {
				verdict = protocol.RuleWatcherGone // still running, but no longer reporting
			}
		}
		if verdict != 0 && sandbox >= 0 {
			kill(verdict)
		}
		if p[1].Revents != 0 {
			oob := make([]byte, 64)
			n, on, _, _, err := unix.Recvmsg(control, buf, oob, unix.MSG_CMSG_CLOEXEC)
			if err == unix.EINTR {
				continue
			}
			if n <= 0 { // box is gone
				if sandbox < 0 || ended(0) {
					os.Exit(0)
				}
				kill(protocol.RuleBoxGone)
			}
			if m, err := unix.ParseSocketControlMessage(oob[:on]); err == nil && len(m) == 1 && sandbox < 0 {
				if fds, err := unix.ParseUnixRights(&m[0]); err == nil && len(fds) == 1 {
					sandbox = fds[0]
					unix.Write(control, []byte{1})
				}
			}
		}
		if p[2].Revents != 0 && sandbox >= 0 && diedAt.IsZero() {
			diedAt = time.Now() // the watcher may still be reading the last events
		}
		if !diedAt.IsZero() && (closed || time.Since(diedAt) > 2*time.Second) {
			os.Exit(cut)
		}
	}
}

// judge applies the kill rules as events arrive, before they are queued or written.
type judge struct {
	protocol.WatchConfig
	guard    *os.File
	in       chan<- protocol.Event
	sent     atomic.Bool
	launches [protocol.MaxLaunches]int64 // when each of the latest ones happened
	next     int
	warned   int64
	own159   bool // the first program ended with the code that also means "gVisor was stopped by Linux"
}

func (j *judge) event(e protocol.Event) {
	if j.Session && e.Type == "exec" && e.First {
		return
	}
	if j.Held && e.Type == "exec" {
		if e.First {
			return
		}
		j.Held, e.First, e.By = false, true, ""
	}
	r := j.broken(e)
	killed := r != protocol.RuleNone && j.Kill[r] && j.kill(r) // first, because every microsecond counts
	j.in <- e
	if killed { // from here, so that it is there before the watcher hears that the sandbox ended
		j.in <- protocol.Event{Time: time.Now().UnixNano(), Type: "kill", PID: e.PID, By: e.By, Path: e.Path, Result: protocol.RuleText[r]}
	}
	if r == protocol.RuleRate && !j.Kill[r] && e.Time-j.warned > int64(time.Second) {
		j.warned = e.Time
		j.in <- protocol.Event{Time: e.Time, Type: "alert", Result: protocol.RuleText[r]}
	}
}

// kill tells the guard, and returns whether this was the first time.
func (j *judge) kill(r protocol.Rule) bool {
	if !j.sent.CompareAndSwap(false, true) {
		return false
	}
	j.guard.Write([]byte{byte(r)})
	return true
}

func (j *judge) broken(e protocol.Event) protocol.Rule {
	switch e.Type {
	case "lost":
		return protocol.RuleLost
	case "ptrace":
		return protocol.RulePtrace
	case "exec":
		// The first program is the one the user asked for, so it is not checked against the list.
		if len(j.Programs) > 0 && !e.First && !(e.Original && slices.Contains(j.Programs, e.Path)) {
			return protocol.RuleProgram
		}
		oldest := j.launches[j.next]
		j.launches[j.next] = e.Time
		j.next = (j.next + 1) % protocol.MaxLaunches
		if oldest != 0 && e.Time-oldest < int64(time.Second) {
			return protocol.RuleRate
		}
	}
	return protocol.RuleNone
}
