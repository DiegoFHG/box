// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
)

const maxLog = 8 << 20 // for each of two files, so the latest 8 to 16 MB are kept

// ReadyFD is where a run in the background reports that it has started.
const ReadyFD = 3

type logFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int
}

func openLog(id string) (*logFile, error) {
	if err := os.MkdirAll(history.LogDir, 0o700); err != nil {
		return nil, err
	}
	l := &logFile{path: history.LogPath(id)}
	var err error
	l.f, err = os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	return l, err
}

func (l *logFile) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+len(b) > maxLog && l.size > 0 {
		f, err := os.OpenFile(l.path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_APPEND, 0o600)
		if err == nil {
			err = errors.Join(os.Rename(l.path, l.path+".1"), os.Rename(l.path+".new", l.path))
		}
		if err != nil {
			return 0, err
		}
		l.f.Close()
		l.f, l.size = f, 0
	}
	n, err := l.f.Write(b)
	l.size += n
	return n, err
}

func Detach(o *options.Options, args []string) (int, error) { return detach("background", o, args) }

// detach starts the same command again in the background and waits until its program runs.
func detach(verb string, o *options.Options, args []string) (int, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return 125, err
	}
	cmd := exec.Command("/proc/self/exe", append([]string{verb}, args...)...)
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{w}
	if len(o.Ports) == 0 { // with ports, box itself passes the traffic on
		cmd.Env = append(os.Environ(), "GOMAXPROCS=1") // less memory
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 125, err
	}
	w.Close()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() { cmd.Process.Signal(<-stop) }() // Ctrl-C while it is still downloading
	id, _ := io.ReadAll(r)
	if len(id) > 0 {
		fmt.Print(string(id))
		return 0, nil
	}
	cmd.Wait() // it has already said why
	return max(cmd.ProcessState.ExitCode(), 1), nil
}

// announce reports to the waiting command and lets go of its terminal.
func announce(id string) {
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err == nil {
		unix.Dup3(int(null.Fd()), 2, 0)
		null.Close()
	}
	f := os.NewFile(ReadyFD, "ready")
	fmt.Fprintln(f, id)
	f.Close()
}
