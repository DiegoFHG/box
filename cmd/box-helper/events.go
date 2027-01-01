// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/DiegoFHG/box/internal/protocol"
)

func readSandbox(fd int, j *judge) error {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(p, 60_000)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return errors.Join(errors.New("watcher: the sandbox never connected"), err)
		}
		break
	}
	c, _, err := unix.Accept(fd)
	if err != nil {
		return fmt.Errorf("watcher: %w", err)
	}
	unix.Close(fd)
	buf := make([]byte, 1<<20)
	if _, err := unix.Read(c, buf); err != nil { // the handshake: its version is 1 or later
		return fmt.Errorf("watcher: %w", err)
	}
	if _, err := unix.Write(c, []byte{8, 1}); err != nil {
		return fmt.Errorf("watcher: %w", err)
	}
	var dropped uint32
	for {
		n, err := unix.Read(c, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return nil // the sandbox is gone
		}
		now := time.Now().UnixNano()
		if n < 8 {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "gVisor", Count: 1})
			continue
		}
		size, kind := int(binary.LittleEndian.Uint16(buf)), binary.LittleEndian.Uint16(buf[2:])
		if d := binary.LittleEndian.Uint32(buf[4:]); d != dropped {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "gVisor", Count: uint64(d - dropped)})
			dropped = d
		}
		if size < 8 || size > n {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "gVisor", Count: 1})
			continue
		}
		if kind == msgTaskExit && firstEnded159(buf[size:n]) {
			j.own159 = true
		}
		if j.Loading && waitsForInput(kind, buf[size:n], j.Resolver == "") {
			j.Loading = false
			os.NewFile(6, "box").Write([]byte{1})
		}
		e, ok, err := decode(kind, buf[size:n])
		if err != nil {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "gVisor", Count: 1})
		} else if ok {
			e.Time = now
			j.event(e)
		}
	}
}

// waitsForInput recognizes the calls with which programs read standard input or begin to watch it.
// Shells wait with poll, where the file is not visible here. Without a network, an endless wait for a single file
// can only be for input or for another program, and saving during that is harmless.
func waitsForInput(kind uint16, b []byte, offline bool) bool {
	var sysno, file uint64
	switch kind {
	case msgRead:
		fields(b, func(n protowire.Number, v uint64, _ []byte) error {
			if n == 4 {
				file = v
			}
			return nil
		})
		return file == 0
	case msgRaw:
		var args [11]uint64
		fields(b, func(n protowire.Number, v uint64, _ []byte) error {
			if n < 11 {
				args[n] = v
			}
			return nil
		})
		sysno = args[4]
		return sysno == unix.SYS_READV && int32(args[5]) == 0 || sysno == unix.SYS_EPOLL_CTL && args[6] == unix.EPOLL_CTL_ADD && int32(args[7]) == 0 ||
			offline && sysno == unix.SYS_POLL && args[6] == 1 && int32(args[7]) < 0
	}
	return false
}

func firstEnded159(b []byte) (yes bool) {
	first := false
	fields(b, func(n protowire.Number, v uint64, b []byte) error {
		if n == 1 {
			return fields(b, func(n protowire.Number, v uint64, _ []byte) error {
				first = first || n == 4 && v == 1
				return nil
			})
		}
		yes = yes || n == 2 && (uint32(v)&0x7f == uint32(unix.SIGSYS) || uint32(v)&0xffff == 159<<8)
		return nil
	})
	return first && yes
}

// decode reads the few fields the history keeps. Environment variables are left out: they often hold secrets.
func decode(kind uint16, b []byte) (e protocol.Event, ok bool, err error) {
	argv, path := protowire.Number(3), protowire.Number(2)
	switch kind {
	case msgStart:
		e.Type, e.First, argv, path = "exec", true, 4, 0
	case msgExec:
		e.Type = "exec"
	case msgOpen:
		e.Type, argv, path = "open", 0, 6
	case msgConnect:
		e.Type, argv, path = "connect", 0, 0
	case msgPtrace, msgRaw:
		e.Type, argv, path = "ptrace", 0, 0
	default:
		return e, false, nil
	}
	left, ok := protocol.MaxArgsText, true
	var changed, fromImage bool
	cut := func(b []byte) string {
		if len(b) > left {
			b, e.Cut = b[:left], true
		}
		left -= len(b)
		return string(b)
	}
	err = fields(b, func(n protowire.Number, v uint64, b []byte) error {
		switch {
		case n == 1:
			return fields(b, func(n protowire.Number, v uint64, b []byte) error {
				switch n {
				case 4:
					e.PID = int32(v)
				case 9:
					e.By = string(b[:min(len(b), 64)])
				case 10:
					e.Parent = int32(v)
				}
				return nil
			})
		case n == path:
			e.Path = cut(b)
		case n == argv:
			if left > 0 && len(e.Args) < 256 {
				e.Args = append(e.Args, cut(b))
			} else {
				e.Cut = true
			}
		case kind == msgExec && n == 9, kind == msgExec && n == 20: // written during the run, or only in memory
			changed = changed || v != 0
		case kind == msgExec && n == 15:
			fromImage = v != 0
		case kind == msgRaw && n == 4:
			e.Name = map[uint64]string{310: "process_vm_readv", 311: "process_vm_writev"}[v]
		case (kind == msgPtrace || kind == msgRaw) && n == 5: // the other process
			e.Count = uint64(uint32(v))
		case kind == msgConnect && n == 6:
			a, isIP := sockaddr(b)
			if !isIP || a.Addr().IsLoopback() || a.Addr().IsUnspecified() {
				ok = false // stays inside the sandbox
			}
			e.Addr = a.String()
		}
		return nil
	})
	e.Original = fromImage && !changed
	if kind == msgRaw && (e.Name == "" || e.Count == uint64(uint32(e.PID))) {
		ok = false // reading its own memory is harmless
	}
	// Opening another process's /proc/<pid>/mem is ptrace-equivalent control. Treat it like ptrace, so the
	// same rule kills the run and records it. Reading one's own memory (/proc/self/mem, or one's own pid) is fine.
	if kind == msgOpen && procMemTarget(e.Path, e.PID) {
		e.Type = "ptrace"
	}
	return e, ok, err
}

// procMemRule matches /proc/<pid>/mem and /proc/<pid>/task/<tid>/mem, capturing the process's pid.
var procMemRule = regexp.MustCompile(`^/proc/(\d+)(?:/task/\d+)?/mem$`)

// procMemTarget tells whether this path reaches another process's memory. Paths through /proc/self or
// /proc/thread-self, and one's own pid, are one's own memory and are left alone.
func procMemTarget(path string, caller int32) bool {
	m := procMemRule.FindStringSubmatch(path)
	if m == nil {
		return false
	}
	pid, err := strconv.Atoi(m[1])
	return err == nil && int32(pid) != caller
}

func fields(b []byte, f func(n protowire.Number, v uint64, b []byte) error) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		var v uint64
		var s []byte
		switch typ {
		case protowire.VarintType:
			v, n = protowire.ConsumeVarint(b)
		case protowire.BytesType:
			s, n = protowire.ConsumeBytes(b)
		default:
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		if err := f(num, v, s); err != nil {
			return err
		}
	}
	return nil
}

func sockaddr(b []byte) (netip.AddrPort, bool) {
	if len(b) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(b[2:])
	switch binary.LittleEndian.Uint16(b) {
	case unix.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port), true
	case unix.AF_INET6:
		if len(b) >= 24 {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port), true
		}
	}
	return netip.AddrPort{}, false
}

// gVisor's message numbers, from pkg/sentry/seccheck/points/common.proto.
const (
	msgStart    = 1
	msgExec     = 3
	msgTaskExit = 5
	msgRaw      = 6
	msgRead     = 9
	msgOpen     = 7
	msgConnect  = 10
	msgPtrace   = 38
)
