// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/files"
	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

// A session is a function's sandbox that takes one command after another, so files, and with --keep also variables,
// stay between them. It has a box process of its own in the background, like any other run, which applies the
// same limits and rules. That process listens on a socket for "box session run". The commands reach a small program
// inside through its standard input, and the output comes back the same way, so nothing new connects
// the sandbox with this server.

const (
	savedDir   = "/var/lib/box/saved"
	copyPrefix = ".copy-"                // a session that is only saved to start another from it
	keepLogs   = 20                      // shortened outputs of one session that can still be read in full
	interrupt  = 1500 * time.Millisecond // for an interpreter to stop what it does and keep its variables
	answerIn   = 3 * time.Second         // for the program inside to report that a command was killed
)

func sessionSocket(id string) string { return filepath.Join(state.RunsDir, id, "session.sock") }

// request is what "box session run", save and copy send, together with where output and errors go.
type request struct {
	Task protocol.Task
	Time time.Duration // 0 for the session's own
	Code string
	Out  string
	Save string // a folder to make, instead of a command
}

type session struct {
	id   string
	o    *options.Options
	hist *history.Record
	key  string
	l    *net.UnixListener

	inR, outR *io.PipeReader // to and from the program inside
	inW, outW *io.PipeWriter
	sending   sync.Mutex

	over chan string   // asks Run to end the sandbox, and says why
	dead chan struct{} // closed when it has ended
	text string        // set before that
	why  protocol.Ending
	peak func() int64

	mu    sync.Mutex
	now   *command
	n     int
	since int64 // how much of the history earlier results have covered
}

// command is the one that runs now.
type command struct {
	conn   *net.UnixConn
	out    [2]*os.File
	files  *io.PipeWriter // with --out
	answer chan protocol.TaskDone
}

func newSession(id string, o *options.Options, hist *history.Record, image containerd.Image) (*session, error) {
	key, err := snapshotKey(o, image)
	if err != nil {
		return nil, err
	}
	if o.Restore != "" && key != o.RestoreKey {
		return nil, errors.New("this session was saved with another version of box, gVisor or the image, on another processor, or under another policy, so it cannot go on here")
	}
	s := &session{id: id, o: o, hist: hist, key: key, over: make(chan string, 1), dead: make(chan struct{}), peak: func() int64 { return 0 }}
	s.inR, s.inW = io.Pipe()
	s.outR, s.outW = io.Pipe()
	return s, nil
}

// serve takes commands until the session ends.
func (s *session) serve(ctx context.Context) error {
	var err error
	if s.l, err = net.ListenUnix("unix", &net.UnixAddr{Name: sessionSocket(s.id)}); err != nil {
		return err
	}
	if err := os.Chmod(sessionSocket(s.id), 0o600); err != nil {
		return err
	}
	go s.receive()
	go func() {
		for {
			if s.o.Idle > 0 {
				s.l.SetDeadline(time.Now().Add(s.o.Idle))
			}
			c, err := s.l.AcceptUnix()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				s.end(fmt.Sprintf("stopped: unused for %s", s.o.Idle))
				return
			}
			if err != nil {
				return
			}
			s.handle(ctx, c)
			c.Close()
		}
	}()
	return nil
}

func (s *session) end(why string) {
	select {
	case s.over <- why:
	default:
	}
}

// close tells whoever waits that the sandbox is gone.
func (s *session) close(text string, why protocol.Ending) {
	s.text, s.why = text, why
	close(s.dead)
	if s.l != nil {
		s.l.Close()
	}
	s.inW.Close()
	s.inR.Close()
	s.outR.Close()
}

func (s *session) send(kind byte, b []byte) error {
	s.sending.Lock()
	defer s.sending.Unlock()
	return protocol.WriteFrame(s.inW, kind, b)
}

// Write passes a part of the stream of files to the program inside.
func (s *session) Write(b []byte) (int, error) {
	return len(b), s.send(protocol.FrameFiles, b)
}

// receive sorts what comes out of the sandbox. All of it is untrusted, and can only reach the run that waits now.
func (s *session) receive() {
	for {
		kind, b, err := protocol.ReadFrame(s.outR)
		if err != nil {
			select {
			case <-s.dead:
			default:
				s.end("stopped: its output was damaged from inside")
				io.Copy(io.Discard, s.outR)
			}
			return
		}
		s.mu.Lock()
		c := s.now
		s.mu.Unlock()
		if c == nil {
			continue
		}
		switch kind {
		case protocol.FrameOutput:
			c.out[0].Write(b)
		case protocol.FrameErrors:
			c.out[1].Write(b)
		case protocol.FrameFiles:
			if c.files != nil {
				c.files.Write(b)
			}
		case protocol.FrameTaken:
			c.conn.SetWriteDeadline(time.Now().Add(time.Second)) // its reader is always waiting
			protocol.WriteFrame(c.conn, kind, nil)
		case protocol.FrameDone:
			var d protocol.TaskDone
			if json.Unmarshal(b, &d) == nil {
				select {
				case c.answer <- d:
				default:
				}
			}
		}
	}
}

func (s *session) handle(ctx context.Context, conn *net.UnixConn) {
	given, body, err := receiveOrder(conn)
	defer func() {
		for _, f := range given {
			f.Close()
		}
	}()
	var r request
	if err == nil {
		err = json.Unmarshal(body, &r)
	}
	if err != nil || len(given) != 3 {
		return
	}
	var res protocol.Result
	if r.Save != "" {
		res = s.save(ctx, r.Save)
	} else {
		res = s.run(conn, given, r)
	}
	b, err := json.Marshal(res)
	if err != nil {
		return
	}
	for _, f := range given { // first, so that whoever reads the output sees its end
		f.Close()
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	s.sending.Lock() // no other goroutine writes to it by now, but the last sign for input may be on its way
	defer s.sending.Unlock()
	protocol.WriteFrame(conn, protocol.FrameDone, b)
}

func (s *session) run(conn *net.UnixConn, given []*os.File, r request) (res protocol.Result) {
	s.n++
	if s.n > keepLogs {
		old := history.LogPath(fmt.Sprintf("%s-%d", s.id, s.n-keepLogs))
		os.Remove(old)
		os.Remove(old + ".1")
	}
	res = protocol.Result{Run: fmt.Sprintf("%s-%d", s.id, s.n), Session: s.id, Ended: protocol.EndBox, Network: networkText(s.o)}
	refuse := func(err error) protocol.Result {
		res.Message = err.Error()
		return res
	}
	r.Task.Out = r.Out != ""
	if len(r.Task.Args) == 0 {
		return refuse(errors.New("no command given"))
	}
	c := &command{conn: conn, out: [2]*os.File{given[1], given[2]}, answer: make(chan protocol.TaskDone, 1)}
	var collect *collector
	if r.Out != "" {
		var err error
		if collect, err = newCollector(r.Out, nil); err != nil {
			return refuse(err)
		}
		from, to := io.Pipe()
		c.files = to
		collect.files = to
		go collect.read(from)
	}
	s.hist.Add(protocol.Event{Type: "command", Name: fmt.Sprint(s.n), Args: r.Task.Args})
	began := time.Now()
	s.mu.Lock()
	s.now = c
	s.mu.Unlock()

	begun := make(chan struct{})
	go func() { // the files, then the command
		defer close(begun)
		if r.Code != "" {
			if skipped, err := files.Send(s, r.Code, true, nil); err != nil || skipped > 0 {
				s.hist.Add(protocol.Event{Type: "alert", Result: strings.TrimSpace(fmt.Sprintf("--code: %d files were left out: only ordinary files are copied, at most %d and %d MB. %s", skipped, protocol.MaxFiles, protocol.MaxFileBytes>>20, errorText(err)))})
			}
		}
		if b, err := json.Marshal(r.Task); err == nil {
			s.send(protocol.FrameTask, b)
		}
	}()
	signals, gone := make(chan byte, 4), make(chan struct{})
	go func() { // what the run sends while it waits: input and signals
		defer close(gone)
		for {
			kind, b, err := protocol.ReadFrame(conn)
			if err != nil {
				return
			}
			switch {
			case kind == protocol.FrameInput:
				<-begun
				s.send(kind, b)
			case kind == protocol.FrameSignal && len(b) == 1:
				select {
				case signals <- b[0]:
				default:
				}
			}
		}
	}()

	limit := s.o.Time
	if r.Time > 0 {
		limit = r.Time
	}
	var late, kill, never <-chan time.Time
	if limit > 0 {
		late = time.After(limit)
	}
	reason, why := "", protocol.EndFinished
	stop := func(how unix.Signal) { // a kept interpreter is first asked, so that its variables stay
		if kill != nil {
			how = unix.SIGKILL
		}
		wait := 10 * time.Second
		if r.Task.Keep && how != unix.SIGKILL {
			how, wait = unix.SIGINT, interrupt
		}
		s.send(protocol.FrameSignal, []byte{byte(how)})
		if how == unix.SIGKILL {
			kill = time.After(200 * time.Millisecond) // again: it may only just be starting
			if never == nil {
				never = time.After(answerIn)
			}
		} else {
			kill = time.After(wait)
		}
	}
	first := unix.SIGKILL
	if r.Task.Keep {
		first = unix.SIGINT
	}
	var done protocol.TaskDone
	ended := false
	for waiting := true; waiting; {
		select {
		case done = <-c.answer:
			waiting = false
		case <-late:
			late = nil
			reason, why = fmt.Sprintf("stopped: out of time (%s)", limit), protocol.EndTimeout
			stop(first)
		case <-gone:
			gone = nil
			if why == protocol.EndFinished {
				reason, why = "stopped: nobody waited for it any more", protocol.EndStopped
			}
			stop(first)
		case sig := <-signals:
			if why == protocol.EndFinished {
				reason, why = "stopped by signal", protocol.EndStopped
			}
			stop(unix.Signal(sig))
		case <-kill:
			stop(unix.SIGKILL)
		case <-never:
			s.end("stopped: it did not react any more")
			never = nil
		case <-s.dead:
			waiting, ended = false, true
		}
	}
	res.Seconds = float64(time.Since(began).Milliseconds()) / 1000
	s.mu.Lock()
	s.now = nil
	s.mu.Unlock()
	if collect != nil {
		if ended {
			c.files.CloseWithError(io.ErrUnexpectedEOF)
			<-collect.done
			collect.root.Close()
		} else {
			collect.finish(s.hist, io.Discard)
		}
		for _, h := range collect.saved {
			res.Files = append(res.Files, protocol.SavedFile{Name: h.Name, Size: uint64(h.Size)})
		}
	}
	switch {
	case ended:
		res.Ended, res.Over = s.why, true
		res.Message = s.text + "; the session is over"
	case reason != "":
		res.Ended, res.Message = why, reason
	default:
		res.Ended, res.ExitCode = protocol.EndFinished, &done.Code
		res.Message = fmt.Sprintf("finished, exit code %d", done.Code)
		if done.Code == 137 {
			res.Ended, res.ExitCode = protocol.EndMemory, nil
			res.Message = fmt.Sprintf("killed, most likely for passing the memory limit of %d MB, which all of the session shares", s.o.Memory>>20)
		}
	}
	if r.Task.Keep {
		res.Variables = "kept"
		if done.Lost || ended {
			res.Variables = "lost"
		}
	}
	if !ended {
		s.hist.Add(protocol.Event{Type: "result", Name: fmt.Sprint(s.n), Result: res.Message})
	}
	res.MemoryMB = (s.peak() + 1<<19) >> 20
	s.events(&res)
	return res
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// events adds what the history says about the time since the last result.
func (s *session) events(res *protocol.Result) {
	f, err := os.Open(history.Path(s.id))
	if err != nil {
		return
	}
	defer f.Close()
	f.Seek(s.since, io.SeekStart)
	b, _ := io.ReadAll(f)
	for line := range strings.Lines(string(b)) {
		if !strings.HasSuffix(line, "\n") {
			break // still being written
		}
		s.since += int64(len(line))
		var e protocol.Event
		if json.Unmarshal([]byte(line), &e) == nil {
			addEvent(res, e)
		}
	}
	if len(res.Blocked) > 0 {
		res.Message += blockedText
	}
}

// saved describes a saved session.
type saved struct {
	Args  []string // of its "box session start"
	Key   string
	Image string
	From  string
	Time  time.Time
}

// save copies the memory of the sandbox to disk, with all its files and programs. It goes on afterwards.
func (s *session) save(ctx context.Context, dir string) (res protocol.Result) {
	res = protocol.Result{Session: s.id, Ended: protocol.EndBox}
	if len(s.o.Secrets) > 0 {
		res.Message = "a session with secrets cannot be saved or copied: a copy would share its stand-ins"
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, loadTime)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(launcherDir, s.id), "--root", filepath.Join("/run/containerd/runc", namespace),
		"checkpoint", "--leave-running", "--image-path", dir, s.id).CombinedOutput()
	if err != nil {
		res.Message = fmt.Sprintf("save the session: %v: %s", err, lastLine(string(out)))
		return res
	}
	b, err := json.Marshal(saved{Args: s.o.SessionArgs, Key: s.key, Image: s.o.Image, From: s.id, Time: time.Now()})
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "session.json"), b, 0o600)
	}
	if err != nil {
		res.Message = err.Error()
		return res
	}
	s.hist.Add(protocol.Event{Type: "saved", Result: "a copy of the session"})
	res.Ended, res.Message = protocol.EndFinished, "saved"
	return res
}

// receiveOrder reads what "box run" or "box session" hands over: input, output, errors, and a description.
func receiveOrder(c *net.UnixConn) (files []*os.File, body []byte, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var cred *unix.Ucred
	raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || cred.Uid != 0 {
		return nil, nil, errors.New("only root may use this sandbox")
	}
	if _, err := c.Write([]byte{1}); err != nil {
		return nil, nil, err
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	size, oob := make([]byte, 4), make([]byte, 128)
	n, on, _, _, err := c.ReadMsgUnix(size, oob)
	if err != nil || n != 4 {
		return nil, nil, errors.Join(errors.New("incomplete request"), err)
	}
	m, err := unix.ParseSocketControlMessage(oob[:on])
	if err != nil || len(m) != 1 {
		return nil, nil, errors.New("incomplete request")
	}
	fds, err := unix.ParseUnixRights(&m[0])
	if err != nil {
		return nil, nil, err
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		files = append(files, os.NewFile(uintptr(fd), "handed over"))
	}
	want := binary.BigEndian.Uint32(size)
	if len(fds) != 3 || want > maxOrder {
		return files, nil, errors.New("bad request")
	}
	body = make([]byte, want)
	_, err = io.ReadFull(c, body)
	return files, body, err
}

// handOver is the other side of it.
func handOver(c *net.UnixConn, what any, stdout, stderr *os.File) error {
	b, err := json.Marshal(what)
	if err != nil {
		return err
	}
	if len(b) > maxOrder {
		return errors.New("the command is too long")
	}
	if _, _, err := c.WriteMsgUnix(binary.BigEndian.AppendUint32(nil, uint32(len(b))), unix.UnixRights(0, int(stdout.Fd()), int(stderr.Fd())), nil); err != nil {
		return err
	}
	_, err = c.Write(b)
	return err
}

var savedName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
