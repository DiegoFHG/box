// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/parts"
	"github.com/DiegoFHG/box/internal/protocol"
)

// The guard is the only part that acts on the watcher's word. It holds a handle to one sandbox and
// can do one thing with it: kill it. It understands single bytes from the watcher and nothing else,
// so a watcher that has been taken over can at worst end its own run.
type guard struct {
	control *os.File // the guard kills the sandbox when this closes, so also when box dies
	done    chan struct{}
	broken  protocol.Rule
	cut     bool // gVisor ended before the program inside did
	failed  bool
}

// startGuard also returns the pipe that the watcher reports to.
func startGuard(o *options.Options) (*guard, *os.File, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	ours, theirs := os.NewFile(uintptr(pair[0]), "control"), os.NewFile(uintptr(pair[1]), "control")
	defer theirs.Close()
	r, w, err := os.Pipe()
	if err != nil {
		ours.Close()
		return nil, nil, err
	}
	defer r.Close()
	program, err := parts.HelperPath()
	if err != nil {
		ours.Close()
		w.Close()
		return nil, nil, err
	}
	cmd := exec.Command(program, "guard")
	cmd.Args[0] = "box-helper"
	cmd.Env = []string{"GOMAXPROCS=1"}
	cmd.Dir = "/"
	cmd.Stderr = options.HelperErrors(o)
	cmd.ExtraFiles = []*os.File{theirs, r}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWIPC}
	if err := cmd.Start(); err != nil {
		ours.Close()
		w.Close()
		return nil, nil, err
	}
	g := &guard{control: ours, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		switch code := cmd.ProcessState.ExitCode(); {
		case code > protocol.GuardBase && code < protocol.GuardBase+int(protocol.RuleEnd):
			g.broken = protocol.Rule(code - protocol.GuardBase)
		case code == protocol.CutCode:
			g.cut = true
		case code != 0:
			g.failed = true
		}
		close(g.done)
	}()
	return g, w, nil
}

// protect hands over the sandbox and returns once the guard has it.
func (g *guard) protect(fd int) error {
	c := int(g.control.Fd())
	if err := unix.Sendmsg(c, []byte{1}, unix.UnixRights(fd), nil, 0); err != nil {
		return err
	}
	unix.SetsockoptTimeval(c, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	if n, err := unix.Read(c, make([]byte, 1)); n != 1 {
		return errors.Join(errors.New("the guard did not answer"), err)
	}
	return nil
}
