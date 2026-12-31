// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/files"
	"github.com/DiegoFHG/box/internal/protocol"
)

// This is process 1 of a session. It runs one command after another, as the same user and with the same few rights
// as they have. A command can disturb it, but gains nothing by that: box believes nothing it says beyond
// "this is the output", and enforces the limits from outside.

type agent struct {
	mu      sync.Mutex // one frame at a time
	kept    map[string]*interpreter
	started chan struct{}

	procs struct {
		sync.Mutex
		wait map[int]chan syscall.WaitStatus
	}
	job struct {
		sync.Mutex
		input chan []byte
		pid   int // also its process group
	}
}

func runSession() error {
	signal.Notify(make(chan os.Signal, 1)) // none of them ends the session, and programs start with the usual ones
	if err := prepareWork(); err != nil {
		return err
	}
	a := &agent{kept: map[string]*interpreter{}, started: make(chan struct{}, 1)}
	a.procs.wait = map[int]chan syscall.WaitStatus{}
	go a.reap()
	in := bufio.NewReaderSize(os.Stdin, 64<<10)
	var incoming *receiver
	for {
		kind, b, err := protocol.ReadFrame(in)
		if err != nil {
			os.Exit(0) // box has ended the session
		}
		switch kind {
		case protocol.FrameFiles:
			if incoming == nil {
				incoming = receive(protocol.WorkInside)
			}
			incoming.w.Write(b)
		case protocol.FrameTask:
			var t protocol.Task
			if err := json.Unmarshal(b, &t); err != nil {
				return err
			}
			var failed error
			if incoming != nil {
				failed = incoming.finish()
				incoming = nil
			}
			a.job.Lock()
			a.job.input, a.job.pid = make(chan []byte, 4), 0
			a.job.Unlock()
			go a.run(t, failed)
		case protocol.FrameInput:
			a.job.Lock()
			if a.job.input != nil {
				a.job.input <- b // box sends the next only after the answer to this one
			}
			a.job.Unlock()
		case protocol.FrameSignal:
			a.job.Lock()
			if len(b) == 1 && a.job.pid > 1 {
				unix.Kill(-a.job.pid, unix.Signal(b[0]))
			}
			a.job.Unlock()
		}
	}
}

func (a *agent) send(kind byte, b []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if protocol.WriteFrame(os.Stdout, kind, b) != nil {
		os.Exit(0)
	}
}

// Write sends a piece of the files.
func (a *agent) Write(b []byte) (int, error) { a.send(protocol.FrameFiles, b); return len(b), nil }

func (a *agent) run(t protocol.Task, failed error) {
	var before map[string]stamp
	if t.Out {
		before = stamps()
	}
	if t.Dir == "" {
		t.Dir = protocol.WorkInside
	}
	done, err := protocol.TaskDone{Code: 127}, failed
	if err == nil {
		if t.Keep {
			done, err = a.keep(t)
		} else {
			done, err = a.fresh(t)
		}
	}
	if err != nil {
		a.send(protocol.FrameErrors, []byte("box: start program: "+err.Error()+"\n"))
	}
	a.job.Lock()
	a.job.input, a.job.pid = nil, 0
	a.job.Unlock()
	if t.Out {
		os.MkdirAll(protocol.OutInside, 0o755)
		files.Send(a, protocol.OutInside, protocol.OutFiles, func(name string, st fs.FileInfo) bool { return before[name] != stampOf(st) })
	}
	b, _ := json.Marshal(done)
	a.send(protocol.FrameDone, b)
}

// fresh runs a command as a new process. What it leaves running stays until the session ends.
func (a *agent) fresh(t protocol.Task) (protocol.TaskDone, error) {
	path := t.Args[0]
	if !strings.Contains(path, "/") {
		var err error
		if path, err = exec.LookPath(path); err != nil {
			return protocol.TaskDone{Code: 127}, err
		}
	}
	stdin, err := os.Open("/dev/null")
	if err != nil {
		return protocol.TaskDone{Code: 127}, err
	}
	var feed *os.File
	if t.Input {
		stdin.Close()
		if stdin, feed, err = os.Pipe(); err != nil {
			return protocol.TaskDone{Code: 127}, err
		}
	}
	out, err := newOutput(a)
	if err != nil {
		return protocol.TaskDone{Code: 127}, err
	}
	out.listen()
	exit, err := a.start(path, t.Args, t.Env, t.Dir, stdin, out[0].w, out[1].w)
	stdin.Close()
	fed := make(chan struct{})
	stop := make(chan struct{})
	if feed == nil {
		close(fed)
	} else {
		go func() {
			defer close(fed)
			for open := true; ; a.send(protocol.FrameTaken, nil) {
				select {
				case b := <-a.job.input:
					if len(b) == 0 {
						feed.Close()
						open = false
					} else if open {
						if _, err := feed.Write(b); err != nil {
							open = false
						}
					}
				case <-stop:
					return
				}
			}
		}()
	}
	done := protocol.TaskDone{Code: 127}
	if err == nil {
		done.Code = exitCode(<-exit)
	}
	close(stop)
	if feed != nil {
		feed.Close()
	}
	<-fed
	out.finish()
	out.close() // what still runs keeps its own ends
	return done, err
}

func exitCode(ws syscall.WaitStatus) int {
	if ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ws.ExitStatus()
}

// start runs a program in a process group of its own.
func (a *agent) start(path string, args, env []string, dir string, fds ...*os.File) (<-chan syscall.WaitStatus, error) {
	var nums []uintptr
	for _, f := range fds {
		nums = append(nums, f.Fd())
	}
	a.procs.Lock() // so that reap does not see the end before it knows the beginning
	defer a.procs.Unlock()
	pid, err := syscall.ForkExec(path, args, &syscall.ProcAttr{Dir: dir, Env: merge(os.Environ(), env), Files: nums, Sys: &syscall.SysProcAttr{Setpgid: true}})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", args[0], err)
	}
	c := make(chan syscall.WaitStatus, 1)
	a.procs.wait[pid] = c
	a.job.Lock()
	a.job.pid = pid
	a.job.Unlock()
	select {
	case a.started <- struct{}{}:
	default:
	}
	return c, nil
}

func merge(env, more []string) []string {
	for _, e := range more {
		k, _, _ := strings.Cut(e, "=")
		for i := 0; i < len(env); i++ {
			if strings.HasPrefix(env[i], k+"=") {
				env = append(env[:i], env[i+1:]...)
				i--
			}
		}
		env = append(env, e)
	}
	return env
}

// reap collects every process that ends, as process 1 has to.
func (a *agent) reap() {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			<-a.started // there is none now
			continue
		}
		a.procs.Lock()
		if c := a.procs.wait[pid]; c != nil {
			c <- ws
			delete(a.procs.wait, pid)
		}
		a.procs.Unlock()
	}
}

// interpreter is a Python or Node.js that stays, and runs one file after another; see internal/parts/src.
type interpreter struct {
	pid     int
	exit    <-chan syscall.WaitStatus
	orders  *os.File
	answers chan int
	out     output
	input   *os.File // its standard input, a file that is filled again for each command
}

func (a *agent) keep(t protocol.Task) (protocol.TaskDone, error) {
	failed := protocol.TaskDone{Code: 127}
	k := a.kept[t.Args[0]]
	if k != nil {
		select {
		case <-k.exit: // it ended between two commands
			k.close()
			k = nil
		default:
		}
	}
	var err error
	if k == nil {
		if k, err = a.interpreter(t.Args[0]); err != nil {
			return failed, err
		}
		a.kept[t.Args[0]] = k
	} else {
		a.job.Lock()
		a.job.pid = k.pid
		a.job.Unlock()
	}
	k.out.listen()
	end := func(ws syscall.WaitStatus) (protocol.TaskDone, error) {
		k.out.finish()
		delete(a.kept, t.Args[0])
		k.close()
		return protocol.TaskDone{Code: exitCode(ws), Lost: true}, nil
	}
	if err := errors.Join(k.input.Truncate(0), seek(k.input)); err != nil {
		return failed, err
	}
	for t.Input {
		select {
		case b := <-a.job.input:
			t.Input = len(b) > 0
			if _, err := k.input.Write(b); err != nil {
				return failed, err
			}
			a.send(protocol.FrameTaken, nil)
		case ws := <-k.exit:
			return end(ws)
		}
	}
	if err := seek(k.input); err != nil {
		return failed, err
	}
	b, err := json.Marshal(map[string]any{"file": t.Args[1], "args": t.Args[2:], "env": t.Env})
	if err != nil {
		return failed, err
	}
	if _, err := k.orders.Write(append(b, '\n')); err != nil {
		return end(<-k.exit)
	}
	select {
	case code := <-k.answers:
		k.out.finish()
		return protocol.TaskDone{Code: code & 255}, nil
	case ws := <-k.exit:
		return end(ws)
	}
}

func seek(f *os.File) error { _, err := f.Seek(0, io.SeekStart); return err }

func (a *agent) interpreter(name string) (*interpreter, error) {
	driver := protocol.Keeper(name)
	path, err := exec.LookPath(name)
	if err != nil || driver == "" {
		return nil, errors.Join(errors.New("only python and node can be kept"), err)
	}
	input, err := os.CreateTemp("", ".box-input-")
	if err != nil {
		return nil, err
	}
	os.Remove(input.Name())
	or, ow, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	ar, aw, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	out, err := newOutput(a)
	if err != nil {
		return nil, err
	}
	k := &interpreter{out: out, orders: ow, input: input, answers: make(chan int, 1)}
	k.exit, err = a.start(path, []string{name, driver}, nil, protocol.WorkInside, input, out[0].w, out[1].w, or, aw)
	or.Close()
	aw.Close()
	if err != nil {
		k.close()
		return nil, err
	}
	a.job.Lock()
	k.pid = a.job.pid
	a.job.Unlock()
	go func() {
		defer ar.Close()
		for lines := bufio.NewScanner(ar); lines.Scan(); {
			if n, err := strconv.Atoi(lines.Text()); err == nil {
				k.answers <- n
			}
		}
	}()
	return k, nil
}

func (k *interpreter) close() {
	k.orders.Close()
	k.input.Close()
	k.out.close()
}

// output is where a command, or an interpreter that stays, writes to. What programs in the background write after
// the end of their command is read and dropped, so that they can go on.
type output [2]*stream

type stream struct {
	a    *agent
	kind byte
	w    *os.File

	mu     sync.Mutex
	active bool
	mark   []byte // the end of a command's output, written by the agent itself
	seen   chan struct{}
}

func newOutput(a *agent) (o output, err error) {
	for i, kind := range []byte{protocol.FrameOutput, protocol.FrameErrors} {
		r, w, err := os.Pipe()
		if err != nil {
			return o, err
		}
		o[i] = &stream{a: a, kind: kind, w: w}
		go o[i].read(r)
	}
	return o, nil
}

func (o output) listen() {
	for _, s := range o {
		s.mu.Lock()
		s.active = true
		s.mu.Unlock()
	}
}

// finish returns once everything written until now has been sent.
func (o output) finish() {
	for _, s := range o {
		b := make([]byte, 24)
		rand.Read(b)
		mark, seen := []byte(hex.EncodeToString(b)), make(chan struct{})
		s.mu.Lock()
		s.mark, s.seen = mark, seen
		s.mu.Unlock()
		s.w.Write(mark) // short enough that Linux never splits it
		<-seen
	}
}

func (o output) close() {
	for _, s := range o {
		s.w.Close()
	}
}

func (s *stream) read(r *os.File) {
	buf := make([]byte, 64<<10)
	var held []byte
	for {
		n, err := r.Read(buf)
		if err != nil {
			r.Close()
			return
		}
		all := append(held, buf[:n]...)
		held = nil
		s.mu.Lock()
		if i := bytes.Index(all, s.mark); s.mark != nil && i >= 0 {
			if s.active && i > 0 {
				s.a.send(s.kind, all[:i])
			}
			s.active, s.mark = false, nil
			close(s.seen)
			s.mu.Unlock()
			continue
		}
		keep := 0
		for k := min(len(all), len(s.mark)-1); k > 0; k-- {
			if bytes.HasSuffix(all, s.mark[:k]) {
				keep = k
				break
			}
		}
		if send := all[:len(all)-keep]; s.active && len(send) > 0 {
			s.a.send(s.kind, send)
		}
		held = bytes.Clone(all[len(all)-keep:])
		s.mu.Unlock()
	}
}

type stamp struct {
	size, time int64
	inode      uint64
}

func stampOf(st fs.FileInfo) stamp {
	s := stamp{size: st.Size(), time: st.ModTime().UnixNano()}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		s.inode = sys.Ino
	}
	return s
}

func stamps() map[string]stamp {
	all := map[string]stamp{}
	fs.WalkDir(os.DirFS(protocol.OutInside), ".", func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if st, err := d.Info(); err == nil {
				all[name] = stampOf(st)
			}
		}
		return nil
	})
	return all
}

// receiver puts files where box wants them, in place of what is there.
type receiver struct {
	w    *io.PipeWriter
	done chan error
}

func receive(dir string) *receiver {
	r, w := io.Pipe()
	rec := &receiver{w, make(chan error, 1)}
	go func() {
		_, err := files.Receive(r, protocol.CodeFiles, func(h protocol.FileHeader, from io.Reader) error {
			path := filepath.Join(dir, h.Name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if h.Link != "" {
				return os.Symlink(h.Link, path)
			}
			mode := os.FileMode(0o644)
			if h.Run {
				mode = 0o755
			}
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, from)
			return errors.Join(err, f.Close())
		})
		io.Copy(io.Discard, r)
		rec.done <- err
	}()
	return rec
}

func (r *receiver) finish() error {
	r.w.Close()
	if err := <-r.done; err != nil {
		return fmt.Errorf("copy the files to %s: %w", protocol.WorkInside, err)
	}
	return nil
}
