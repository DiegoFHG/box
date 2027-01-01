// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/parts"
	"github.com/DiegoFHG/box/internal/protocol"
)

// The watcher is a separate process, one per run. It receives gVisor's events and the firewall's
// decisions and writes the history. A sandbox that has been taken over can send it anything, so it
// has no privileges, no network and no files except the ones it is handed.

// traceConfig tells gVisor what to report and where. If it cannot connect, the sandbox does not start.
func traceConfig(sock string, o *options.Options) []byte {
	type point struct {
		Name    string   `json:"name"`
		Context []string `json:"context_fields"`
		Extra   []string `json:"optional_fields,omitempty"`
	}
	who := []string{"group_id", "process_name", "parent_thread_group_id"}
	points := []point{{"container/start", who[:1], nil}}
	exec := point{"sentry/execve", who, nil}
	if len(o.Programs) > 0 {
		exec.Extra = []string{"binary_info"} // whether the file came with the image
	}
	points = append(points, exec)
	names := []string{"syscall/connect/enter", "syscall/ptrace/enter",
		"syscall/sysno/310/enter", "syscall/sysno/311/enter"} // process_vm_readv and process_vm_writev
	// Not kept, but each message carries the number of lost events, so an exit reports any that came last.
	names = append(names, "sentry/task_exit")
	if o.Save != "" {
		names = append(names, "syscall/read/enter", "syscall/sysno/19/enter", "syscall/sysno/233/enter", "syscall/sysno/7/enter") // readv, epoll_ctl and poll
	}
	// Opens are always watched: a cross-process /proc/<pid>/mem access is ptrace-equivalent control of
	// another process, so it is caught here and killed like ptrace. Without --trace-files only those
	// suspicious opens are kept in the history; the rest are dropped by the watcher.
	names = append(names, "syscall/open/enter", "syscall/openat/enter", "syscall/creat/enter")
	for _, n := range names {
		points = append(points, point{n, who, nil})
	}
	b, _ := json.Marshal(map[string]any{"trace_session": map[string]any{
		"name": "Default", "points": points,
		"sinks": []any{map[string]any{"name": "remote", "config": map[string]any{"endpoint": sock, // up to about 40 ms of waiting for a busy watcher before an event is lost
			"retries": 12}}},
	}})
	return b
}

// startWatcher returns once the watcher's socket is ready to accept the sandbox.
// With --snapshot, one byte arrives on the pipe when the function first waits for its input.
func startWatcher(history, dir string, o *options.Options, n *network.Network, reports *os.File) (cmd *exec.Cmd, loaded *os.File, err error) {
	if err := os.MkdirAll(protocol.EmptyDir, 0o555); err != nil {
		return nil, nil, err
	}
	sock := filepath.Join(dir, "events.sock")
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	listener := os.NewFile(uintptr(fd), "events")
	defer listener.Close()
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: sock}); err != nil {
		return nil, nil, err
	}
	if err := errors.Join(os.Chmod(sock, 0o600), unix.Listen(fd, 1),
		os.WriteFile(filepath.Join(dir, "trace.json"), traceConfig(sock, o), 0o600)); err != nil {
		return nil, nil, err
	}
	log, err := os.OpenFile(history, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return nil, nil, err
	}
	defer log.Close()
	if err := unix.Flock(int(log.Fd()), unix.LOCK_SH); err != nil {
		return nil, nil, err
	}
	loaded, tell, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer tell.Close()
	files := []*os.File{listener, log, reports, tell}
	conf := protocol.WatchConfig{Kill: o.Kill, Programs: o.Programs, Held: o.Held && o.Restore == "" || o.Work && !o.Session, Session: o.Session, Loading: o.Save != "", Files: o.TraceFiles}
	if n != nil {
		fw, err := openFirewallLog(n.LogGroup())
		if err != nil {
			return nil, nil, fmt.Errorf("firewall log: %w", err)
		}
		defer fw.Close()
		files = append(files, fw)
		conf.Resolver, conf.Moved = n.Host.String()+":53", n.Moved()
	}
	arg, err := json.Marshal(conf)
	if err != nil {
		return nil, nil, err
	}
	program, err := parts.HelperPath()
	if err != nil {
		return nil, nil, err
	}
	cmd = exec.Command(program, "watch", string(arg))
	cmd.Args[0] = "box-helper"
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.Dir = "/"
	cmd.Stderr = options.HelperErrors(o)
	cmd.ExtraFiles = files
	// Its own session, so that Ctrl-C ends the program and not the record of it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWIPC}
	return cmd, loaded, cmd.Start()
}

// openFirewallLog subscribes to the packets that this run's rules send to an NFLOG group.
func openFirewallLog(group uint16) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "firewall")
	fail := func(err error) (*os.File, error) { f.Close(); return nil, err }
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fail(err)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	be32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	for _, attr := range []struct {
		kind uint16
		data []byte
	}{
		{1, []byte{1}},              // bind this group
		{2, append(be32(64), 2, 0)}, // copy the first 64 bytes of each packet
		{5, be32(1)},                // report each packet at once
	} {
		body := binary.LittleEndian.AppendUint16(nil, uint16(4+len(attr.data)))
		body = append(binary.LittleEndian.AppendUint16(body, attr.kind), attr.data...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		m := binary.LittleEndian.AppendUint32(nil, uint32(20+len(body)))
		m = binary.LittleEndian.AppendUint16(m, 4<<8|1) // NFLOG configuration
		m = binary.LittleEndian.AppendUint16(m, unix.NLM_F_REQUEST|unix.NLM_F_ACK)
		m = append(m, 0, 0, 0, 0, 0, 0, 0, 0, unix.AF_UNSPEC, 0)
		m = append(binary.BigEndian.AppendUint16(m, group), body...)
		if err := unix.Sendto(fd, m, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return fail(err)
		}
		ack := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, ack, 0)
		if err != nil {
			return fail(err)
		}
		if n < 20 || binary.LittleEndian.Uint16(ack[4:]) != unix.NLMSG_ERROR {
			return fail(errors.New("unexpected reply"))
		}
		if e := int32(binary.LittleEndian.Uint32(ack[16:])); e != 0 {
			return fail(syscall.Errno(-e))
		}
	}
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{})
	return f, nil
}
