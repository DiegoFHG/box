// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package sandbox starts, watches and ends sandboxes.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/console"
	runcoptions "github.com/containerd/containerd/api/types/runc/options"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/distribution/reference"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/parts"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

const (
	namespace = "box"
	// Not under /run, which many systems mount without permission to run programs.
	launcherDir = "/var/lib/box/launchers"
	startWithin = 30 * time.Second
	// Releases before this one are open to a published escape to host root.
	oldestGVisor = 20261130
)

func Run(o *options.Options) (code int, err error) {
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root to create sandboxes; run it with sudo")
	}
	if err := gvisorVersion(); err != nil {
		return 125, err
	}
	if err := PackOptions(o); err != nil {
		return 125, err
	}
	ctx := namespaces.WithNamespace(context.Background(), namespace)
	client, err := containerd.New(socket(), containerd.WithTimeout(5*time.Second))
	if err != nil {
		return 125, fmt.Errorf("cannot reach containerd at %s: %w", socket(), err)
	}
	defer client.Close()
	if err := reap(ctx, client); err != nil {
		fmt.Fprintln(os.Stderr, "box: could not clean up an earlier run:", err)
	}
	image, err := getImage(ctx, client, o.Image)
	if err != nil {
		return 125, err
	}

	if o.Snapshot && o.Save == "" {
		if o.Container {
			return 125, errors.New("only functions can start from a snapshot")
		}
		if err := useSnapshot(o, image); err != nil {
			return 125, err
		}
	}

	pruned := make(chan struct{})
	go func() {
		defer close(pruned)
		if err := history.Prune(); err != nil {
			fmt.Fprintln(os.Stderr, "box: could not remove old histories:", err)
		}
	}()
	defer func() { <-pruned }()

	var published forwarder
	if err := published.listen(o.Ports); err != nil {
		return 125, err
	}
	defer published.close()
	id := state.NewID()
	o.ID = id
	dir, err := state.Claim(id)
	if err != nil {
		return 125, err
	}
	path := history.Path(id)
	var hold *holder
	if o.Held {
		path = history.UnusedPath(id)
		if hold, err = newHolder(id, o); err != nil {
			return 125, errors.Join(err, os.RemoveAll(dir))
		}
	}
	hist, err := history.Open(path, true)
	if err != nil {
		return 125, errors.Join(fmt.Errorf("history: %w", err), os.RemoveAll(dir))
	}
	ended, why := "", protocol.EndBox // why the run ended, for the history
	peak := func() int64 { return 0 }
	finished := false
	defer func() {
		defer hist.F.Close()
		if finished {
			return
		}
		if ended == "" {
			ended = "box failed"
			if err != nil {
				ended += ": " + err.Error()
			}
		}
		err = errors.Join(err, history.Finish(id, protocol.Event{Result: ended, Code: &code, Why: why, Memory: peak()}))
		if hold != nil {
			hold.unanswered()
		}
	}()
	var replaced chan struct{}
	defer func() {
		if replaced != nil {
			<-replaced
		}
	}()
	defer func() {
		// Remove the record last, so an interrupted cleanup is finished by the next run.
		if cerr := remove(ctx, client, id); cerr != nil {
			err = errors.Join(err, fmt.Errorf("cleanup: %w", cerr))
		}
	}()
	if hold == nil {
		if err := begin(id, o, hist); err != nil {
			return 125, err
		}
	}
	var sess *session
	if o.Session {
		if sess, err = newSession(id, o, hist, image); err != nil {
			return 125, err
		}
		defer func() {
			if ended == "" {
				ended = "box failed"
				if err != nil {
					ended += ": " + err.Error()
				}
			}
			sess.close(ended, why)
		}()
	}
	waiter := "" // the program in a ready sandbox
	if hold != nil && o.Restore == "" {
		if waiter, err = parts.HelperPath(); err != nil {
			return 125, err
		}
	}
	library := ""
	if !o.ImageMemory {
		if alpine, err := isAlpine(ctx, client, image, id); err != nil {
			return 125, fmt.Errorf("look into the image: %w", err)
		} else if alpine {
			if library, err = parts.MemoryPath(); err != nil {
				return 125, err
			}
		}
	}
	var gate *gateway
	if len(o.Secrets) > 0 {
		if gate, err = newGateway(ctx, client, image, id, o); err != nil {
			return 125, err
		}
		defer gate.stop()
		o.GatewayEnv, o.GatewayFiles = gate.variables, gate.files
	}
	starting, cancel := context.WithCancel(ctx)
	defer cancel()
	started := startDeadline(id, cancel)
	defer started()
	type made struct {
		c   containerd.Container
		err error
	}
	var packed *packs
	var collect *collector
	if o.Out != "" {
		if collect, err = newCollector(o.Out, o.Stdout()); err != nil {
			return 125, err
		}
		o.Mark = collect.mark
	}
	files := []containerd.NewContainerOpts{containerd.WithImage(image)}
	if o.Container {
		files = append(files, containerd.WithNewSnapshot(id, image))
	} else {
		packed = &packs{files: filepath.Join(dir, "files"), code: o.CodeFile}
		if packed.image, err = packImage(ctx, client, image, id); err != nil {
			return 125, fmt.Errorf("prepare the image: %w", err)
		}
		if packed.parts, err = packParts(); err != nil {
			return 125, err
		}
		if err := os.MkdirAll(protocol.EmptyDir, 0o555); err != nil {
			return 125, err
		}
	}
	container := make(chan made, 1)
	launcher := filepath.Join(launcherDir, id)
	go func() {
		c, err := client.NewContainer(starting, id, append(files,
			containerd.WithNewSpec(spec(id, dir, o, image, waiter, library, packed)...),
			// containerd's own shim drives runsc here, the same way Docker does it.
			containerd.WithRuntime("io.containerd.runc.v2", &runcoptions.Options{BinaryName: launcher}))...)
		container <- made{c, err}
	}()
	var c containerd.Container
	created := func() error {
		if container == nil {
			return nil
		}
		m := <-container
		container, c = nil, m.c
		return m.err
	}
	defer created() // before the cleanup, which removes it
	if err = network.NewNamespace(id); err != nil {
		return 125, fmt.Errorf("network namespace: %w", err)
	}
	var netw *network.Network
	if o.Net != "off" || len(o.Ports) > 0 || len(o.Join) > 0 {
		logf := func(name, result string) {
			hist.Add(protocol.Event{Type: "lookup", Name: name, Result: result})
			if os.Getenv("BOX_DEBUG") != "" {
				fmt.Fprintf(os.Stderr, "box: lookup %q: %s\r\n", name, result)
			}
		}
		if netw, err = network.Setup(id, o, logf); err != nil {
			return 125, err
		}
		defer netw.Close()
	}
	if gate != nil {
		if err := gate.start(o, netw, hist); err != nil {
			return 125, fmt.Errorf("gateway: %w", err)
		}
	}
	g, reports, err := startGuard(o)
	if err != nil {
		return 125, fmt.Errorf("guard: %w", err)
	}
	defer g.control.Close()
	watcher, loaded, err := startWatcher(path, dir, o, netw, reports)
	reports.Close()
	if err != nil {
		return 125, fmt.Errorf("watcher: %w", err)
	}
	defer loaded.Close()
	go watcher.Wait()
	if err := writeFiles(dir, id, o, netw); err != nil {
		return 125, err
	}
	err = created()
	if err != nil {
		watcher.Process.Kill() // it has nothing to watch
		return 125, fmt.Errorf("create sandbox: %w", err)
	}

	var stdout, stderr, messages io.Writer = o.Stdout(), o.Stderr(), os.Stderr
	if collect != nil {
		stdout = collect
	}
	if o.JSON {
		messages = io.Discard // the result says it
	}
	if o.Detached {
		l, err := openLog(id)
		if err != nil {
			return 125, err
		}
		stdout, stderr, messages = l, l, l
	}
	var task containerd.Task
	var tty console.Console
	var create cio.Creator
	ready := make(chan struct{})
	if o.TTY {
		if tty, err = console.ConsoleFromFile(os.Stdin); err != nil {
			return 125, errors.New("-t needs a terminal")
		}
		if err := tty.SetRaw(); err != nil {
			return 125, err
		}
		defer tty.Reset()
		create = cio.NewCreator(cio.WithStreams(tty, tty, nil), cio.WithTerminal, cio.WithFIFODir(dir))
	} else {
		var in io.Reader
		if sess != nil {
			in, stdout = sess.inR, sess.outW
		} else if o.Layer != "" {
			never := endless{make(chan struct{})}
			defer close(never.closed)
			in = never
		} else if o.Save != "" {
			never := endless{make(chan struct{})}
			defer close(never.closed)
			in, stdout = never, os.Stderr
		} else if hold != nil {
			in, stdout, stderr = &onEOF{Reader: hold, f: func() {
				<-ready
				if task != nil {
					task.CloseIO(ctx, containerd.WithStdinCloser)
				}
			}}, output{hold, 0}, output{hold, 1}
		} else if o.Stdin || o.Restore != "" {
			from := io.Reader(os.Stdin)
			if !o.Stdin {
				from = strings.NewReader("") // the saved function expects an input, if only an empty one
			}
			in = &onEOF{Reader: from, f: func() {
				<-ready
				if task != nil {
					task.CloseIO(ctx, containerd.WithStdinCloser)
				}
			}}
		}
		create = cio.NewCreator(cio.WithStreams(in, stdout, stderr), cio.WithFIFODir(dir))
	}
	task, err = c.NewTask(starting, create)
	close(ready)
	if err != nil {
		return 125, fmt.Errorf("start sandbox: %w", err)
	}
	if err := noDumps(int(task.Pid())); err != nil {
		return 125, err
	}
	done, err := task.Wait(ctx)
	if err != nil {
		return 125, err
	}
	sandbox, err := unix.PidfdOpen(int(task.Pid()), 0)
	if err != nil {
		return 125, err
	}
	defer unix.Close(sandbox)
	if err := g.protect(sandbox); err != nil {
		return 125, fmt.Errorf("guard: %w", err)
	}
	var rulesChanged <-chan error
	if netw != nil {
		if rulesChanged, err = netw.WatchRules(); err != nil {
			return 125, err
		}
	}
	if !o.Container {
		secondStage(starting, int(task.Pid()))
	}
	if err := task.Start(starting); err != nil {
		why = protocol.EndStart
		return 127, fmt.Errorf("start program: %w", err)
	}
	started()
	peak = memoryPeak(int(task.Pid()))
	if len(o.Ports) > 0 {
		published.serve(netw.IP, o.Ports)
	}
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGWINCH)
	defer signal.Stop(sig)
	if sess != nil {
		sess.peak = peak
		if o.Restore != "" {
			hist.Add(protocol.Event{Type: "loaded", Result: "from a saved session"})
		}
		if err := sess.serve(ctx); err != nil {
			return 125, err
		}
	}
	if o.Detached {
		announce(id)
	}
	if o.Restore != "" && sess == nil {
		hist.Add(protocol.Event{Type: "loaded", Result: "from a copy saved " + snapshotTime(o.Restore)})
		if hold != nil {
			hold.once.Do(func() { close(hold.waiting) })
		}
	}
	var clientGone <-chan struct{}
	if hold != nil {
		broken := make(chan struct{})
		stop := make(chan struct{})
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			select {
			case <-rulesChanged:
				close(broken)
			case <-stop:
			}
		}()
		small := time.AfterFunc(500*time.Millisecond, debug.FreeOSMemory)
		err = hold.accept(o, func() bool {
			now, err := client.GetImage(ctx, image.Name())
			return err == nil && now.Target().Digest == image.Target().Digest
		}, sig, g.done, broken)
		small.Stop()
		close(stop)
		<-stopped
		if err == errNotUsed {
			ended, why = "not used", protocol.EndFinished
			return 0, nil
		}
		if hold.conn != nil {
			replaced = make(chan struct{})
			go func() { // the next one, for the next run
				defer close(replaced)
				time.Sleep(50 * time.Millisecond)
				hold.replace(o)
			}()
		}
		if err != nil {
			return 125, err
		}
		messages = hold.files[2]
		// Registered last, so it runs first: answer once the history is complete, and clean up after that.
		defer func() {
			if ended == "" {
				ended = "box failed"
				if err != nil {
					ended += ": " + err.Error()
				}
			}
			if ferr := history.Finish(id, protocol.Event{Result: ended, Code: &code, Why: why, Memory: peak()}); ferr != nil {
				code, err = 125, errors.Join(err, ferr)
			}
			finished = true
			if err != nil {
				fmt.Fprintln(messages, "box:", err)
			}
			hold.answer(code, id)
		}()
		if err := hold.start(id, o, hist, image, ctx); err != nil {
			return 125, err
		}
		clientGone = hold.signals(sig)
		collect = hold.collect
		if o.JSON {
			messages = io.Discard
		}
	}
	resize := func() {
		if tty != nil {
			if s, err := tty.Size(); err == nil {
				task.Resize(ctx, uint32(s.Width), uint32(s.Height))
			}
		}
	}
	resize()
	if hold == nil {
		// Give back what only the start needed. Short runs are over before this.
		defer time.AfterFunc(time.Second, debug.FreeOSMemory).Stop()
	}

	var limit, grace <-chan time.Time
	if o.Time > 0 && sess == nil { // a session applies it to each command
		limit = time.After(o.Time)
	}
	reason, asked, exposed := "", false, false
	var over <-chan string
	if sess != nil {
		over = sess.over
	}
	var isLoaded <-chan bool
	if o.Save != "" {
		isLoaded = whenLoaded(loaded)
	}
	var changed <-chan struct{}
	if o.Layer != "" {
		changed = collect.got
	}
	saved := false
	guardDone, unguarded := (<-chan struct{})(g.done), (<-chan time.Time)(nil)
	for {
		select {
		case s := <-sig:
			if s == syscall.SIGWINCH {
				resize()
				continue
			}
			if asked {
				task.Kill(ctx, syscall.SIGKILL)
				continue
			}
			asked = true
			if sess != nil {
				reason, why = "stopped: somebody asked for it", protocol.EndStopped
				task.Kill(ctx, syscall.SIGKILL)
				continue
			}
			term := s != syscall.SIGINT
			if s == syscall.SIGTERM {
				s = stopSignal(ctx, image)
			}
			task.Kill(ctx, s.(syscall.Signal))
			if term { // whoever asked box itself to stop should not wait for the program
				grace = time.After(10 * time.Second)
			}
		case text := <-over:
			reason, why = text, protocol.EndStopped
			task.Kill(ctx, syscall.SIGKILL)
		case yes := <-isLoaded:
			isLoaded = nil
			if yes {
				if err := saveSandbox(ctx, id, o.Save); err != nil {
					return 125, err
				}
				saved = true
			}
		case <-changed:
			changed = nil
			if collect.err != nil {
				return 125, collect.err
			}
			if err := saveLayer(ctx, id, o.Layer); err != nil {
				return 125, err
			}
			saved = true
			unix.PidfdSendSignal(sandbox, unix.SIGKILL, nil, 0)
		case <-clientGone:
			clientGone, reason, why = nil, "interrupted: box itself was stopped", protocol.EndStopped
			task.Kill(ctx, syscall.SIGKILL)
		case <-grace:
			task.Kill(ctx, syscall.SIGKILL)
		case <-limit:
			reason, why = fmt.Sprintf("stopped: out of time (%s)", o.Time), protocol.EndTimeout
			if err := task.Kill(ctx, syscall.SIGKILL); err != nil && !errdefs.IsNotFound(err) && !gone(sandbox) {
				return 125, fmt.Errorf("could not stop the sandbox: %w", err)
			}
		case err := <-rulesChanged:
			exposed = true
			hist.Add(protocol.Event{Type: "kill", Result: protocol.RuleText[protocol.RuleFirewall]})
			if kerr := task.Kill(ctx, syscall.SIGKILL); kerr != nil && !errdefs.IsNotFound(kerr) && !gone(sandbox) {
				return 125, fmt.Errorf("could not stop the sandbox: %w", kerr)
			}
			if err != nil {
				fmt.Fprintln(messages, "box: firewall check:", err)
			}
		case <-guardDone:
			guardDone = nil
			// Normally the sandbox is dead by now. If the guard itself failed, box does its job.
			unguarded = time.After(time.Second)
		case <-unguarded:
			reason, why = "stopped: the guard failed", protocol.EndBox
			task.Kill(ctx, syscall.SIGKILL)
		case st := <-done:
			task.IO().Wait()
			if tty != nil {
				tty.Reset()
			}
			if st.Error() != nil {
				return 125, st.Error()
			}
			used := peak() // its count goes away with the sandbox
			peak = func() int64 { return used }
			if collect != nil && (o.Layer == "" || saved) {
				collect.finish(hist, messages)
			}
			// With nothing shared there is nothing to save, so the sandbox need not shut down in order.
			if len(o.Folders) == 0 {
				unix.PidfdSendSignal(sandbox, unix.SIGKILL, nil, 0)
			}
			// The verdict is final once the sandbox is gone and the watcher has read everything.
			if len(o.Folders) > 0 {
				if err := stopTask(ctx, task); err != nil {
					return 125, err
				}
			}
			select {
			case <-g.done:
			case <-time.After(5 * time.Second):
				return 125, errors.New("the guard did not finish")
			}
			if exposed {
				g.broken = protocol.RuleFirewall
			}
			if g.cut && g.broken <= protocol.RuleBoxGone && st.ExitCode() == 128+uint32(unix.SIGSYS) {
				g.broken = protocol.RuleGVisor
				hist.Add(protocol.Event{Type: "kill", Result: protocol.RuleText[protocol.RuleGVisor]})
			}
			if g.broken != protocol.RuleNone {
				ended, why = "killed by rule "+protocol.RuleText[g.broken], protocol.EndRule
				fmt.Fprintf(messages, "box: %s\nbox: see what it did with: box trace %s\n", ended, id)
				return protocol.KilledCode, nil
			}
			if saved {
				ended, why = "saved after loading", protocol.EndFinished
				if o.Layer != "" {
					ended = "finished, exit code 0"
				}
				return 0, nil
			}
			if reason == "" {
				why = protocol.EndFinished
			}
			ended = fmt.Sprintf("finished, exit code %d", st.ExitCode())
			if o.Save != "" && !asked && reason == "" && st.ExitCode() == 0 {
				return 125, errNoInput
			}
			if asked {
				ended = fmt.Sprintf("stopped by signal, exit code %d", st.ExitCode())
				if reason == "" {
					why = protocol.EndStopped
				}
			}
			if reason != "" {
				ended = reason
				fmt.Fprintln(messages, "box:", reason)
				if g.failed {
					return 125, nil
				}
				return 124, nil
			}
			if sess != nil && !asked && (st.ExitCode() != 137 || used < o.Memory/10*9) {
				ended, why = "ended from inside: a program killed the first process of the session", protocol.EndStopped
				return 0, nil
			}
			if st.ExitCode() == 137 && !asked {
				ended, why = "killed, most likely for passing its memory limit", protocol.EndMemory
				fmt.Fprintf(messages, "box: the sandbox was killed, most likely for passing its %d MB memory limit\n", o.Memory>>20)
			}
			return int(st.ExitCode()), nil
		}
	}
}

// secondStage waits until gVisor has replaced itself with its second stage, which it does for functions soon after
// its process appears. For a moment during that, Linux shows no network for the process, and a start that looks for it right
// then fails. The start would have to wait for the second stage anyway.
func secondStage(ctx context.Context, pid int) {
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(500 * time.Microsecond) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			return // it is gone, and the start says why
		}
		args := strings.Split(string(b), "\x00")
		if len(b) > 0 && !slices.Contains(args, "--setup-root") {
			return
		}
	}
}

// noDumps keeps Linux from saving the memory of gVisor and its helpers when one of them is stopped for doing something it
// never should. That memory holds everything the program had. Many servers send it to a program that keeps it on disk, such as
// systemd-coredump, and reading it all can also fill the sandbox's memory limit, which hides why gVisor was stopped.
// Such programs get it even with a limit of 0. Only a limit of 1 turns that off, see core(5).
func noDumps(sandbox int) error {
	limit := &unix.Rlimit{Cur: 1, Max: 1}
	if err := unix.Prlimit(sandbox, unix.RLIMIT_CORE, limit, nil); err != nil && err != unix.ESRCH { // if it is gone, the start says why
		return fmt.Errorf("turn off memory dumps: %w", err)
	}
	// Then the rest: the shim that started gVisor, and all below it. Parents come first, because whatever they start later inherits it.
	first := sandbox
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", sandbox)); err == nil {
		after := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		if name, err := os.ReadFile("/proc/" + after[1] + "/comm"); err == nil && strings.HasPrefix(string(name), "containerd-shim") {
			first, _ = strconv.Atoi(after[1])
		}
	}
	for todo := []int{first}; len(todo) > 0; todo = todo[1:] {
		if err := unix.Prlimit(todo[0], unix.RLIMIT_CORE, limit, nil); err != nil && err != unix.ESRCH {
			return fmt.Errorf("turn off memory dumps: %w", err)
		}
		children, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", todo[0]))
		for _, c := range children {
			b, _ := os.ReadFile(c)
			for _, pid := range strings.Fields(string(b)) {
				if n, err := strconv.Atoi(pid); err == nil {
					todo = append(todo, n)
				}
			}
		}
	}
	return nil
}

// gone tells whether the sandbox has ended. It can do so by itself just when box wants to stop it.
func gone(sandbox int) bool {
	n, _ := unix.Poll([]unix.PollFd{{Fd: int32(sandbox), Events: unix.POLLIN}}, 1000)
	return n > 0
}

// startDeadline gives up on a start that is stuck, and writes down where it was. The program inside has not
// run by then. The function it returns ends the wait.
func startDeadline(id string, cancel func()) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
			return
		case <-time.After(startWithin):
		}
		b := make([]byte, 1<<20)
		b = b[:runtime.Stack(b, true)]
		file := filepath.Join("/var/lib/box", "stuck.txt")
		os.WriteFile(file, append([]byte(time.Now().Format(time.RFC3339)+" run "+id+"\n"), b...), 0o600)
		fmt.Fprintf(os.Stderr, "box: the sandbox did not start within %s; details are in %s\n", startWithin, file)
		cancel()
		select {
		case <-done:
		case <-time.After(startWithin):
			os.Exit(125) // the next run cleans up
		}
	}()
	return sync.OnceFunc(func() { close(done) })
}

type onEOF struct {
	io.Reader
	f    func()
	once sync.Once
}

func (r *onEOF) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil {
		r.once.Do(func() { go r.f() })
	}
	return n, err
}

func getImage(ctx context.Context, client *containerd.Client, name string) (containerd.Image, error) {
	if strings.HasPrefix(name, builtHere) {
		return client.GetImage(ctx, name) // a step of a build
	}
	if image, err := builtImage(ctx, client, name); image != nil || err != nil {
		return image, err
	}
	ref, err := reference.ParseDockerRef(name)
	if err != nil {
		return nil, fmt.Errorf("image %q: %w", name, err)
	}
	image, err := client.GetImage(ctx, ref.String())
	if err == nil {
		if ok, err := image.IsUnpacked(ctx, ""); err == nil && ok {
			return image, nil
		}
	} else if !errdefs.IsNotFound(err) {
		return nil, err
	}
	return pullImage(ctx, client, name)
}

func pullImage(ctx context.Context, client *containerd.Client, name string) (containerd.Image, error) {
	ref, err := reference.ParseDockerRef(name)
	if err != nil {
		return nil, fmt.Errorf("image %q: %w", name, err)
	}
	fmt.Fprintln(os.Stderr, "box: downloading", reference.FamiliarString(ref))
	image, err := client.Pull(ctx, ref.String(), containerd.WithPullUnpack)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", reference.FamiliarString(ref), err)
	}
	return image, nil
}

// begin writes the first line of the history, and with it takes the name.
func begin(id string, o *options.Options, hist *history.Record) error {
	info := &protocol.RunInfo{Image: o.Image, Args: o.Args, Profile: o.Profile(), Net: o.Net, Files: o.TraceFiles, Only: o.Programs, Name: o.Name, Join: o.Join}
	for name, list := range options.RuleNames {
		if o.Kill[list[0]] {
			info.Kill = append(info.Kill, name)
		}
	}
	slices.Sort(info.Kill)
	for _, f := range o.Folders {
		info.Folders = append(info.Folders, f.String())
	}
	if o.Layer != "" {
		info.Image = o.Build.Step
	} else if o.Code != "" {
		info.Code = o.Code
	}
	for _, p := range o.Ports {
		info.Ports = append(info.Ports, p.String())
	}
	for _, d := range o.Allow {
		info.Allow = append(info.Allow, d.String())
	}
	info.Allow, info.Secrets = append(info.Allow, o.GatewayText...), o.Secrets
	unlock, err := state.Lock("names.lock")
	if err != nil {
		return err
	}
	if o.Name != "" {
		live, err := history.LiveRuns()
		if err != nil {
			return err
		}
		for _, r := range live {
			if strings.EqualFold(r.Info.Name, o.Name) {
				return fmt.Errorf("the name %q is taken by run %s; stop it first with: box stop %s", o.Name, r.ID, o.Name)
			}
		}
	}
	err = hist.Add(protocol.Event{Type: "start", Run: info})
	unlock()
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	return nil
}
