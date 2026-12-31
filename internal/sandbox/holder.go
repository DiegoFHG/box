// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

// holder is a ready sandbox seen from the process that looks after it.
type holder struct {
	path  string
	key   string
	conn  *net.UnixConn
	files []*os.File
	order order
	stops string // the state of stopMark when this sandbox was asked for

	waiting chan struct{} // closed when the program inside is waiting
	once    sync.Once
	stdin   chan io.Reader
	in      io.Reader
	out     [2]atomic.Pointer[os.File]
	collect *collector // with --out, set before the first of out
}

func newHolder(id string, o *options.Options) (*holder, error) {
	key, err := readyKey(o)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(readyDir, key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	stops, set := os.LookupEnv(stopsEnv)
	if !set {
		stops = stopCount()
	}
	return &holder{stops: stops, key: key, path: filepath.Join(dir, id), waiting: make(chan struct{}), stdin: make(chan io.Reader, 1)}, nil
}

// Read feeds the sandbox's input: nothing at first, then the command, then the user's own input.
func (h *holder) Read(b []byte) (int, error) {
	if h.in == nil {
		h.in = <-h.stdin
	}
	return h.in.Read(b)
}

// output passes on what the sandbox writes, once somebody is there to receive it.
type output struct {
	h *holder
	i int
}

func (w output) Write(b []byte) (int, error) {
	if f := w.h.out[w.i].Load(); f != nil {
		if w.i == 0 && w.h.collect != nil {
			return w.h.collect.Write(b)
		}
		return f.Write(b)
	}
	w.h.once.Do(func() { close(w.h.waiting) }) // the waiting program says that it is there
	return len(b), nil
}

// accept waits until a run takes this sandbox. The other channels end the wait.
func (h *holder) accept(o *options.Options, current func() bool, sig <-chan os.Signal, gone ...<-chan struct{}) error {
	select {
	case <-h.waiting:
	case <-time.After(20 * time.Second):
		return errors.New("the sandbox did not get ready")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: h.path})
	if err != nil {
		return err
	}
	if stopCount() != h.stops {
		l.Close()
		return errNotUsed
	}
	announce(strings.TrimPrefix(h.path, readyDir+"/"))
	type taken struct {
		c   *net.UnixConn
		err error
	}
	got := make(chan taken, 1)
	go func() { c, err := l.AcceptUnix(); got <- taken{c, err} }()
	stale := time.NewTicker(10 * time.Second)
	defer stale.Stop()
	defer l.Close() // also removes the socket
	for {
		select {
		case t := <-got:
			if t.err != nil {
				return t.err
			}
			l.Close()
			return h.receive(t.c)
		case <-sig:
			return errNotUsed
		case <-gone[0]:
			return errNotUsed
		case <-gone[1]:
			return errNotUsed
		case <-stale.C:
			// gVisor, box or the image may have been updated since.
			if key, err := readyKey(o); err != nil || key != h.key || !current() {
				return errNotUsed
			}
		}
	}
}

// "box ready --stop" changes stopMark, so that a replacement that is still starting stops as well.
const (
	stopMark = state.Dir + "/ready-stopped"
	stopsEnv = "BOX_READY_STOPS"
)

func stopCount() string {
	v, _ := fileVersion(stopMark)
	return v
}

// replace starts the sandbox that takes the place of this one. If that fails, it leaves a note for
// "box ready" and "box run" to show, and keeps trying until it works or is no longer wanted.
func (h *holder) replace(o *options.Options) {
	os.Setenv(stopsEnv, h.stops)
	var n *note
	defer func() { n.remove() }()
	for wait := time.Second; ; wait = min(2*wait, time.Minute) {
		if !h.wanted(o) {
			return
		}
		err := startHolder(os.Args[2:], nil)
		if err == nil || !h.wanted(o) {
			return
		}
		if n == nil {
			n = newNote()
		}
		n.write(missing{h.key, os.Args[2:], err.Error()})
		for until := time.Now().Add(wait); time.Now().Before(until); time.Sleep(250 * time.Millisecond) {
			if stopCount() != h.stops {
				return
			}
		}
	}
}

// wanted is false after "box ready --stop", and after an update of gVisor or box.
func (h *holder) wanted(o *options.Options) bool {
	key, err := readyKey(o)
	return err == nil && key == h.key && stopCount() == h.stops
}

var errNotUsed = errors.New("not used")

func (h *holder) receive(c *net.UnixConn) error {
	h.conn = c
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || cred.Uid != 0 {
		return errors.New("only root may use a ready sandbox")
	}
	if _, err := c.Write([]byte{1}); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	size, oob := make([]byte, 4), make([]byte, 128)
	n, on, _, _, err := c.ReadMsgUnix(size, oob)
	if err != nil || n != 4 {
		return errors.Join(errors.New("incomplete request"), err)
	}
	m, err := unix.ParseSocketControlMessage(oob[:on])
	if err != nil || len(m) != 1 {
		return errors.New("incomplete request")
	}
	fds, err := unix.ParseUnixRights(&m[0])
	if err != nil {
		return err
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		h.files = append(h.files, os.NewFile(uintptr(fd), "handed over"))
	}
	want := binary.BigEndian.Uint32(size)
	if len(fds) != 3 || want > maxOrder {
		return errors.New("bad request")
	}
	b := make([]byte, want)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	c.SetReadDeadline(time.Time{})
	return json.Unmarshal(b, &h.order)
}

// feed gives a function that is already loaded its input.
func (h *holder) feed(stdin bool) {
	h.out[0].Store(h.files[1])
	h.out[1].Store(h.files[2])
	if stdin {
		h.stdin <- h.files[0]
	} else {
		h.stdin <- strings.NewReader("")
	}
}

// begin tells the waiting program what to become.
func (h *holder) begin(c protocol.Command) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	h.out[0].Store(h.files[1])
	h.out[1].Store(h.files[2])
	in := io.Reader(strings.NewReader(string(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) + string(b)))
	if c.Stdin {
		in = io.MultiReader(in, h.files[0])
	}
	h.stdin <- in
	return nil
}

// start turns the ready sandbox into the run that was asked for.
func (h *holder) start(id string, o *options.Options, hist *history.Record, image containerd.Image, ctx context.Context) error {
	o.Args, o.Entrypoint, o.Env, o.Workdir, o.Stdin, o.Time = h.order.Args, h.order.Entrypoint, h.order.Env, h.order.Workdir, h.order.Stdin, h.order.Time
	o.JSON, o.Out = h.order.JSON, h.order.Out
	if o.Out != "" {
		var err error
		if h.collect, err = newCollector(o.Out, h.files[1]); err != nil {
			return err
		}
		o.Mark = h.collect.mark
	}
	s, err := image.Spec(ctx)
	if err != nil {
		return err
	}
	args := imageArgs(s, o)
	if len(args) == 0 {
		return errors.New("the image names no program, so give a command after it")
	}
	if err := os.Rename(history.UnusedPath(id), history.Path(id)); err != nil {
		return err
	}
	if err := begin(id, o, hist); err != nil {
		return err
	}
	if o.Restore != "" {
		h.feed(o.Stdin)
		return nil
	}
	return h.begin(protocol.Command{Args: args, Env: o.Env, Dir: o.Workdir, Stdin: o.Stdin, Work: o.Work, Mark: o.Mark})
}

// signals passes on what the run receives, and reports when the run itself is gone.
func (h *holder) signals(sig chan<- os.Signal) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		b := make([]byte, 1)
		for {
			if _, err := io.ReadFull(h.conn, b); err != nil {
				return
			}
			sig <- syscall.Signal(b[0])
		}
	}()
	return gone
}

func (h *holder) answer(code int, id string) {
	for _, f := range h.files { // first, so that whoever reads the output sees its end
		f.Close()
	}
	h.conn.Write(append([]byte{byte(code)}, id...))
	h.conn.Close()
}

func (h *holder) unanswered() {
	h.once.Do(func() {})
	select {
	case h.stdin <- strings.NewReader(""):
	default:
	}
	if h.conn != nil {
		h.conn.Close()
	}
}
