// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

const sessionUsage = "use: box session start, run, save, copy, saved, forget or stop; see: box help"

// Session is "box session".
func Session(args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New(sessionUsage)
	}
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	rest := args[1:]
	switch args[0] {
	case "start":
		o, err := SessionOptions(rest)
		if err != nil {
			return 2, err
		}
		return detach("session-background", o, rest)
	case "run":
		return sessionRun(rest)
	case "save":
		if len(rest) != 2 || !savedName.MatchString(rest[1]) {
			return 2, errors.New("use: box session save SESSION NAME")
		}
		return sessionSave(rest[0], rest[1])
	case "copy":
		return sessionCopy(rest)
	case "saved":
		return 0, listSaved()
	case "forget":
		if len(rest) != 1 || !savedName.MatchString(rest[0]) {
			return 2, errors.New("use: box session forget NAME")
		}
		dir := filepath.Join(savedDir, rest[0])
		if _, err := os.Stat(dir); err != nil {
			return 1, fmt.Errorf("no saved session %q; see: box session saved", rest[0])
		}
		return 0, os.RemoveAll(dir)
	}
	return 2, errors.New(sessionUsage)
}

// SessionOptions reads the options of "box session start".
func SessionOptions(args []string) (*options.Options, error) {
	if !slices.ContainsFunc(args, func(a string) bool { return a == "--from" || strings.HasPrefix(a, "--from=") }) {
		return options.ParseSession(args)
	}
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("from", "", "")
	own := fs.String("name", "", "")
	idle := fs.String("idle", "", "")
	limit := fs.String("time", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return nil, errors.New("with --from, only --name, --time and --idle can be given: all else is as it was saved")
	}
	if !savedName.MatchString(strings.TrimPrefix(*name, copyPrefix)) {
		return nil, fmt.Errorf("no saved session %q; see: box session saved", *name)
	}
	dir := filepath.Join(savedDir, *name)
	b, err := os.ReadFile(filepath.Join(dir, "session.json"))
	if err != nil {
		return nil, fmt.Errorf("no saved session %q; see: box session saved", *name)
	}
	var was saved
	if err := json.Unmarshal(b, &was); err != nil {
		return nil, err
	}
	// Later options win, so these change the saved ones.
	var more []string
	for option, v := range map[string]string{"--name": *own, "--idle": *idle, "--time": *limit} {
		if v != "" {
			more = append(more, option, v)
		} else if option == "--name" {
			more = append(more, option, "")
		}
	}
	image := len(was.Args) - 1 // the last one
	all := append(append(was.Args[:image:image], more...), was.Args[image])
	o, err := options.ParseSession(all)
	if err != nil {
		return nil, err
	}
	o.Restore, o.RestoreKey, o.SessionArgs = dir, was.Key, all
	return o, nil
}

func sessionRun(args []string) (int, error) {
	fs := flag.NewFlagSet("session run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var r request
	var env envFlag
	jsonOut := fs.Bool("json", false, "")
	fs.BoolVar(&r.Task.Keep, "keep", false, "")
	fs.BoolVar(&r.Task.Input, "i", false, "")
	fs.StringVar(&r.Task.Dir, "w", "", "")
	fs.StringVar(&r.Code, "code", "", "")
	fs.StringVar(&r.Out, "out", "", "")
	fs.DurationVar(&r.Time, "time", 0, "")
	fs.Var(&env, "e", "")
	if err := fs.Parse(args); err != nil {
		return 2, fmt.Errorf("%w; the options here are --json, --keep, --code, --out, --time, -i, -e and -w", err)
	}
	if fs.NArg() < 2 || r.Time < 0 {
		return 2, errors.New("use: box session run [options] SESSION COMMAND...")
	}
	var err error
	if r.Code != "" {
		if r.Code, err = options.CodeFolder(r.Code); err != nil {
			return 2, err
		}
	}
	if r.Out != "" {
		if r.Out, err = options.OutFolder(r.Out); err != nil {
			return 2, err
		}
	}
	r.Task.Env, r.Task.Args = env, fs.Args()[1:]
	if r.Task.Keep && (!protocol.Keepable(r.Task.Args[0]) || len(r.Task.Args) < 2 || strings.HasPrefix(r.Task.Args[1], "-")) {
		return 2, errors.New("--keep is for Python and Node.js files: box session run --keep SESSION python3 FILE")
	}
	if !*jsonOut {
		res, err := ask(fs.Arg(0), r, os.Stdout, os.Stderr)
		if err != nil {
			return 125, err
		}
		for _, w := range res.Warnings {
			fmt.Fprintln(os.Stderr, "box:", w)
		}
		if res.Ended != protocol.EndFinished {
			fmt.Fprintln(os.Stderr, "box:", res.Message)
		}
		if res.Variables == "lost" {
			fmt.Fprintln(os.Stderr, "box: the variables are gone; the next --keep starts anew")
		}
		return exitCodeOf(res), nil
	}
	var res *protocol.Result
	parts, full, err := capture(func(out, errs *os.File) (err error) {
		res, err = ask(fs.Arg(0), r, out, errs)
		return err
	})
	if err != nil {
		res = &protocol.Result{Ended: protocol.EndBox, Message: err.Error()}
	}
	addOutput(res, parts, full)
	return exitCodeOf(res), printJSON(res)
}

type envFlag []string

func (e *envFlag) String() string { return "" }

func (e *envFlag) Set(s string) error {
	if k, _, ok := strings.Cut(s, "="); !ok || k == "" {
		return errors.New("use NAME=VALUE")
	}
	*e = append(*e, s)
	return nil
}

func exitCodeOf(res *protocol.Result) int {
	switch res.Ended {
	case protocol.EndFinished:
		if res.ExitCode != nil {
			return *res.ExitCode
		}
		return 0
	case protocol.EndTimeout:
		return 124
	case protocol.EndRule:
		return protocol.KilledCode
	case protocol.EndMemory:
		return 137
	case protocol.EndStopped:
		return 130
	}
	return 125
}

// ask hands a request to the box process of a session and waits for the result.
func ask(want string, r request, stdout, stderr *os.File) (*protocol.Result, error) {
	id, err := history.Find(want)
	if err != nil {
		return nil, fmt.Errorf("no session %q; see: box ps", want)
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sessionSocket(id)})
	if err != nil {
		if _, serr := os.Stat(sessionSocket(id)); serr == nil && state.Alive(id) {
			return nil, err
		}
		if last, lerr := history.LastEvent(history.Path(id)); lerr == nil && last.Type == "end" {
			return nil, fmt.Errorf("the session %s is over: %s", want, history.Printable(last.Result, false))
		}
		return nil, fmt.Errorf("%s is not a session that runs now; see: box ps", want)
	}
	defer c.Close()
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	ours := make(chan error, 1)
	go func() { // it takes one command after another
		_, err := io.ReadFull(c, make([]byte, 1))
		ours <- err
	}()
	select {
	case err := <-ours:
		if err != nil {
			return nil, errors.New("the session has just ended")
		}
	case <-sig:
		return &protocol.Result{Ended: protocol.EndStopped, Message: "stopped before it began", Session: id}, nil
	}
	if err := handOver(c, r, stdout, stderr); err != nil {
		return nil, err
	}
	taken := make(chan struct{}, 1)
	over := make(chan struct{})
	defer close(over)
	writes := make(chan []byte) // so that only one goroutine writes
	go func() {
		for {
			select {
			case s := <-sig:
				protocol.WriteFrame(c, protocol.FrameSignal, []byte{byte(s.(syscall.Signal))})
			case b := <-writes:
				protocol.WriteFrame(c, protocol.FrameInput, b)
			case <-over:
				return
			}
		}
	}()
	if r.Task.Input {
		go func() {
			b := make([]byte, 256<<10)
			for {
				n, err := os.Stdin.Read(b)
				if n > 0 {
					select {
					case writes <- append([]byte(nil), b[:n]...):
					case <-over:
						return
					}
					select {
					case <-taken:
					case <-over:
						return
					}
				}
				if err != nil {
					select {
					case writes <- nil:
					case <-over:
					}
					return
				}
			}
		}()
	}
	for {
		kind, b, err := protocol.ReadFrame(c)
		if err != nil {
			return nil, errors.New("the session's own box process stopped")
		}
		switch kind {
		case protocol.FrameTaken:
			select {
			case taken <- struct{}{}:
			default:
			}
		case protocol.FrameDone:
			res := &protocol.Result{}
			return res, json.Unmarshal(b, res)
		}
	}
}

func saveTo(want, dir string) error {
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	res, err := ask(want, request{Save: dir}, null, null)
	if err == nil && res.Ended != protocol.EndFinished {
		err = errors.New(res.Message)
	}
	return err
}

func newSaved() (string, error) {
	if err := os.MkdirAll(savedDir, 0o700); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(savedDir, copyPrefix+"*")) // left by a box that was stopped
	for _, p := range old {
		if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) > time.Hour {
			os.RemoveAll(p)
		}
	}
	dir := filepath.Join(savedDir, copyPrefix+state.NewID())
	return dir, os.Mkdir(dir, 0o700)
}

func sessionSave(want, name string) (int, error) {
	to := filepath.Join(savedDir, name)
	taken := fmt.Errorf("there is a saved session %q already; remove it first with: box session forget %s", name, name)
	if _, err := os.Lstat(to); err == nil {
		return 1, taken
	}
	dir, err := newSaved()
	if err != nil {
		return 125, err
	}
	defer os.RemoveAll(dir)
	if err := saveTo(want, dir); err != nil {
		return 125, err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, dir, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, os.ErrExist) {
			return 1, taken
		}
		return 125, err
	}
	fmt.Println(name)
	return 0, nil
}

// sessionCopy starts another session from the state that one has now.
func sessionCopy(args []string) (int, error) {
	fs := flag.NewFlagSet("session copy", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return 2, errors.New("use: box session copy [--name NAME] SESSION")
	}
	dir, err := newSaved()
	if err != nil {
		return 125, err
	}
	defer os.RemoveAll(dir)
	if err := saveTo(fs.Arg(0), dir); err != nil {
		return 125, err
	}
	start := []string{"--from", filepath.Base(dir)}
	if *name != "" {
		start = append(start, "--name", *name)
	}
	o, err := SessionOptions(start)
	if err != nil {
		return 125, err
	}
	return detach("session-background", o, start)
}

func listSaved() error {
	entries, err := os.ReadDir(savedDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	n := 0
	for _, e := range entries {
		var s saved
		b, err := os.ReadFile(filepath.Join(savedDir, e.Name(), "session.json"))
		if strings.HasPrefix(e.Name(), ".") || err != nil || json.Unmarshal(b, &s) != nil {
			continue
		}
		if n++; n == 1 {
			fmt.Printf("%-24s %-26s %-20s %s\n", "NAME", "IMAGE", "SAVED", "SIZE")
		}
		var size int64
		files, _ := os.ReadDir(filepath.Join(savedDir, e.Name()))
		for _, f := range files {
			if i, err := f.Info(); err == nil {
				size += i.Size()
			}
		}
		fmt.Printf("%-24s %-26s %-20s %d MB\n", e.Name(), history.Printable(s.Image, false), s.Time.Local().Format("2006-01-02 15:04:05"), (size+1<<19)>>20)
	}
	if n == 0 {
		fmt.Println("none saved; for example: box session save SESSION NAME")
	}
	return nil
}
