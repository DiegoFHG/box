// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/state"
)

// A ready sandbox is a normal one, started ahead of time with all its limits, that has not been told
// yet what to run. Each is used for one run and then thrown away, so nothing passes between runs.
//
// "box ready" starts "box hold" processes. Each sets up a sandbox and listens on a socket. "box run"
// with the same options connects to one of them, hands over its input and output, and passes on signals.
// Inside the sandbox a small waiting program receives the command and replaces itself with it.

const (
	readyDir   = state.Dir + "/ready"
	waiterPath = "/.box-start"
	maxOrder   = 4 << 20
)

// order is what a run adds to a ready sandbox.
type order struct {
	Args       []string
	Entrypoint string
	Env        []string
	Workdir    string
	Stdin      bool
	Time       time.Duration
	JSON       bool
	Out        string
}

// CanUseReady tells whether a run needs nothing that must be known before the sandbox starts.
func CanUseReady(o *options.Options) bool {
	if o.Stdin && isTerminal(0) {
		return false
	}
	return !o.TTY && !o.Detached && o.Name == "" && len(o.Join) == 0 && len(o.Ports) == 0 && len(o.Folders) == 0
}

func isTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return err == nil
}

// readyKey names everything that is fixed once a sandbox has started. It includes the versions of
// gVisor and box, so an update is never bypassed by a sandbox that was started before it.
func readyKey(o *options.Options) (string, error) {
	var allow, block []string
	for _, d := range o.Allow {
		allow = append(allow, d.String())
	}
	for _, p := range o.BlockNet {
		block = append(block, p.String())
	}
	exe, err := fileVersion("/proc/self/exe")
	if err != nil {
		return "", err
	}
	runsc, err := fileVersion(filepath.Join(gvisorDir(), "runsc"))
	if err != nil {
		return "", err
	}
	var command []any // fixed only when it has been loaded already
	if o.Snapshot {
		command = []any{o.Args, o.Entrypoint, o.Env, o.Workdir}
	}
	secrets, err := secretsKey(o)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal([]any{command, secrets, o.Image, o.Container, o.CodeFile, o.Strict, o.KVM, o.User, o.Net, allow, block, o.DNS, o.Memory, o.Disk, o.CPUs, o.PIDs,
		o.Kill, o.Programs, o.TraceFiles, o.ImageMemory, o.Work, socket(), gvisorDir(), exe, runsc})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8]), nil
}

// RunReady uses a ready sandbox if there is one. ok is false if the run must start its own.
func RunReady(o *options.Options) (code int, ok bool) {
	if o.Container && o.Workdir != "" {
		return 0, false // a new sandbox creates the folder if needed; a started one has no right to
	}
	key, err := readyKey(o)
	if err != nil {
		return 0, false
	}
	entries, _ := os.ReadDir(filepath.Join(readyDir, key))
	for _, e := range entries {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(readyDir, key, e.Name())})
		if err != nil {
			continue // another run was first
		}
		code, ok, err := follow(c, o)
		c.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "box:", err)
			return 125, true
		}
		if ok {
			return code, true
		}
	}
	for _, m := range notes() {
		if m.Key == key {
			fmt.Fprintln(os.Stderr, "box: no ready sandbox left, so this start is slower. Replacements are failing; see: box ready")
			break
		}
	}
	return 0, false
}

func follow(c *net.UnixConn, o *options.Options) (code int, ok bool, err error) {
	// The first byte says that this sandbox is ours. Until then, nothing has been handed over.
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		return 0, false, nil
	}
	c.SetReadDeadline(time.Time{})
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	b, err := json.Marshal(order{o.Args, o.Entrypoint, o.Env, o.Workdir, o.Stdin, o.Time, o.JSON, o.Out})
	if err != nil {
		return 0, true, err
	}
	if _, _, err := c.WriteMsgUnix(binary.BigEndian.AppendUint32(nil, uint32(len(b))), unix.UnixRights(0, int(o.Stdout().Fd()), int(o.Stderr().Fd())), nil); err != nil {
		return 0, true, err
	}
	if _, err := c.Write(b); err != nil {
		return 0, true, err
	}
	go func() {
		for s := range sig {
			c.Write([]byte{byte(s.(syscall.Signal))})
		}
	}()
	var answer [1 + 12]byte
	if _, err := io.ReadFull(c, answer[:]); err != nil {
		return 0, true, errors.New("the sandbox's own box process stopped")
	}
	o.ID = string(answer[1:])
	return int(answer[0]), true, nil
}

// missing says why there is one ready sandbox fewer than asked for.
type missing struct {
	Key   string
	Args  []string
	Error string
}

const notesDir = state.Dir + "/ready-missing"

// note is a file that counts only while the process that wrote it holds its lock.
type note struct{ f *os.File }

func newNote() *note {
	if os.MkdirAll(notesDir, 0o700) != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(notesDir, state.NewID()), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	unix.Flock(int(f.Fd()), unix.LOCK_EX)
	return &note{f}
}

func (n *note) write(m missing) {
	if b, err := json.Marshal(m); n != nil && err == nil {
		n.f.Truncate(0)
		n.f.WriteAt(b, 0)
	}
}

func (n *note) remove() {
	if n != nil {
		os.Remove(n.f.Name())
		n.f.Close()
	}
}

// notes lists what is missing now.
func notes() (all []missing) {
	entries, _ := os.ReadDir(notesDir)
	for _, e := range entries {
		f, err := os.Open(filepath.Join(notesDir, e.Name()))
		if err != nil {
			continue
		}
		var m missing
		if unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB) == nil {
			if st, err := f.Stat(); err == nil && time.Since(st.ModTime()) > time.Second {
				os.Remove(f.Name()) // its process is gone
			}
		} else if json.NewDecoder(f).Decode(&m) == nil {
			all = append(all, m)
		}
		f.Close()
	}
	return all
}

func Ready(args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	n, stopAll := 1, false
	for len(args) > 0 {
		if args[0] == "-n" && len(args) > 1 {
			if _, err := fmt.Sscan(args[1], &n); err != nil || n < 1 || n > 1000 {
				return 2, fmt.Errorf("-n %q: use a number from 1 to 1000", args[1])
			}
			args = args[2:]
		} else if args[0] == "--stop" {
			stopAll, args = true, args[1:]
		} else {
			break
		}
	}
	if stopAll && len(args) == 0 {
		return 0, stopReady()
	}
	if len(args) == 0 {
		return 0, listReady()
	}
	o, err := options.Parse(args)
	if err != nil {
		return 2, err
	}
	own := len(o.Args) > 0 || o.Entrypoint != "" || len(o.Env) > 0 || o.Workdir != ""
	if !CanUseReady(o) || o.Stdin || o.Out != "" || own && !o.Snapshot {
		return 2, errors.New("box ready takes an image and the options for limits, network and rules; give everything else to box run (with --snapshot, give the command and its variables here too)")
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4) // starting too many at once only makes each slower
	for i := range n {
		wg.Go(func() {
			slots <- struct{}{}
			errs[i] = startHolder(args, os.Stderr)
			<-slots
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return 125, err
	}
	fmt.Printf("%d ready for: box run %s\n", n, strings.Join(args, " "))
	return 0, nil
}

// startHolder starts one ready sandbox and waits for it.
// Its messages go to complain, or into the error if that is nil.
func startHolder(args []string, complain *os.File) error {
	said := func() error { return nil }
	if complain == nil {
		fd, err := unix.MemfdCreate("messages", unix.MFD_CLOEXEC)
		if err != nil {
			return err
		}
		complain = os.NewFile(uintptr(fd), "messages")
		defer complain.Close()
		said = func() error {
			b, _ := io.ReadAll(io.NewSectionReader(complain, 0, 2000))
			return errors.New(strings.TrimSpace(string(b)))
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd := exec.Command("/proc/self/exe", append([]string{"hold"}, args...)...)
	cmd.Stderr = complain
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1") // less memory
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	w.Close()
	if err != nil {
		return err
	}
	if b, _ := io.ReadAll(r); len(b) > 0 {
		go cmd.Wait()
		return nil
	}
	return errors.Join(errors.New("a sandbox could not be made ready"), cmd.Wait(), said())
}

// holders lists the sandboxes that are waiting, by key.
func holders() (map[string][]string, error) {
	keys, err := os.ReadDir(readyDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	all := map[string][]string{}
	for _, k := range keys {
		ids, err := os.ReadDir(filepath.Join(readyDir, k.Name()))
		if err != nil {
			continue
		}
		for _, id := range ids {
			if state.Alive(id.Name()) {
				all[k.Name()] = append(all[k.Name()], id.Name())
			} else {
				os.Remove(filepath.Join(readyDir, k.Name(), id.Name()))
			}
		}
	}
	return all, nil
}

func listReady() error {
	all, err := holders()
	if err != nil {
		return err
	}
	for _, ids := range all {
		pid, err := state.OwnerOf(ids[0])
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		fmt.Printf("%3d ready for: box run %s\n", len(ids), history.Printable(strings.Join(args[min(2, len(args)):], " "), false))
	}
	gone := notes()
	for _, m := range gone {
		why := strings.TrimPrefix(m.Error[strings.LastIndexByte(m.Error, '\n')+1:], "box: ")
		fmt.Printf("  1 missing, trying again, for: box run %s\n      %s\n", history.Printable(strings.Join(m.Args, " "), false), history.Printable(why, false))
	}
	if len(all)+len(gone) == 0 {
		fmt.Println("none ready; for example: box ready -n 3 python:3.13-alpine")
	}
	return nil
}

func stopReady() error {
	if err := os.WriteFile(stopMark, []byte(state.NewID()), 0o600); err != nil {
		return err
	}
	all, err := holders()
	if err != nil {
		return err
	}
	var ids []string
	for _, list := range all {
		for _, id := range list {
			if err := state.SignalOwner(id, unix.SIGTERM); err != nil {
				return err
			}
			ids = append(ids, id)
		}
	}
	for range 400 {
		left := 0
		for _, id := range ids {
			if state.Alive(id) {
				left++
			}
		}
		if left == 0 {
			fmt.Printf("%d stopped\n", len(ids))
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("some have not stopped after 10 seconds")
}
