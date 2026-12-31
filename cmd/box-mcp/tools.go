// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/protocol"
)

const (
	maxInput     = 8 << 20 // all of one call
	maxFiles     = 200
	showText     = 10 << 10 // of a file handed back
	showTexts    = 40 << 10 // of all of them
	showImage    = 2 << 20
	showImages   = 4
	showOutput   = 10 << 10
	stopPatience = 3 * time.Second
)

type file struct {
	Name     string `json:"name"`
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

type call struct {
	Session  string `json:"session"`
	Language string `json:"language"`
	Code     string `json:"code"`
	Files    []file `json:"files"`
	Input    string `json:"input"`
	Seconds  int    `json:"seconds"`
}

type answer struct {
	protocol.Result
	Files []shownFile `json:"files,omitempty"`
	Saved string      `json:"saved_in,omitempty"`
}

type shownFile struct {
	protocol.SavedFile
	Text  string `json:"text,omitempty"`
	Shown string `json:"shown,omitempty"`
}

func (s *server) describe() string {
	c := s.config
	var b strings.Builder
	fmt.Fprintf(&b, "Languages:\n")
	for _, n := range c.names() {
		l := c.Languages[n]
		fmt.Fprintf(&b, "- %s: %s", n, l.Image)
		note := l.Note
		if p := s.built[l.Image]; p != "" {
			note = strings.TrimPrefix(note+"; installed packages: "+p, "; ")
		}
		if note != "" {
			fmt.Fprintf(&b, " (%s)", note)
		}
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "Network: %s. Memory: %d MB. Time: at most %s.", c.network, c.memory>>20, c.time)
	for i, k := range c.keys {
		if i == 0 {
			b.WriteString("\nKeys: these variables hold a stand-in for a key that you and the code cannot see. Use it like the real key, over https; it is replaced on the way out, and only for these hosts and places.")
		}
		if k.AWS != nil {
			fmt.Fprintf(&b, "\n- %s: for %s. Amazon's libraries find them by themselves, with the region %s", strings.Join(k.Variables(), " and "), strings.Join(k.Names(), ", "), k.AWS.Region)
			continue
		}
		fmt.Fprintf(&b, "\n- %s: for %s, in the %s", k.Name, strings.Join(k.Names(), ", "), k.Where())
	}
	return b.String()
}

type object = map[string]any

func (s *server) protocol() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "box", Title: "box", Version: "0.1.0"}, &mcp.ServerOptions{Capabilities: &mcp.ServerCapabilities{}})
	no, open := false, s.config.network != "off"
	keep := "Files handed back are shown to you if they are small texts or images."
	if s.save != nil {
		keep += " All of them are also saved for the user, in the folder given as saved_in."
	}
	sessions := *s.config.Sessions > 0
	kept := "Every call starts from nothing: no files, variables or installed packages are kept from earlier calls, so send all that the code needs."
	if sessions {
		kept = "Without session, every call starts from nothing: no files, variables or installed packages are kept from earlier calls, so send all that the code needs. With a session from start_session, they are."
	}
	input := object{
		"language": object{"type": "string", "enum": s.config.names()},
		"code":     object{"type": "string", "description": "The whole program. Print what you want to see."},
		"files": object{"type": "array", "description": "More files for the current folder, such as data or modules.", "items": object{"type": "object", "additionalProperties": false, "required": []string{"name", "content"}, "properties": object{
			"name":     object{"type": "string", "description": "For example data/sales.csv"},
			"content":  object{"type": "string"},
			"encoding": object{"type": "string", "enum": []string{"text", "base64"}, "description": "text unless you say otherwise"}}}},
		"input":   object{"type": "string", "description": "What the program reads from standard input"},
		"seconds": object{"type": "integer", "minimum": 1, "maximum": max(1, int(s.config.time/time.Second)), "description": "A shorter time limit than the usual one"}}
	if sessions {
		input["session"] = object{"type": "string", "description": "Run it in this session, from start_session"}
		s.sessionTools(srv)
	}
	srv.AddTool(&mcp.Tool{
		Name: "run_code",
		Description: "Run code in an isolated sandbox and get its output. " + kept + "\n" +
			s.describe() + "\nThe current folder, /work, is writable and holds the code and your files. To hand files back, write them to /work/out, which exists. " + keep +
			"\nThe result says why the run ended. Long output is shortened in the middle; read_output shows the rest. These limits are set by the user and cannot be changed from here.",
		InputSchema: object{"type": "object", "additionalProperties": false, "required": []string{"language", "code"}, "properties": input},
		Annotations: &mcp.ToolAnnotations{Title: "Run code in a sandbox", DestructiveHint: &no, OpenWorldHint: &open},
	}, handle(s.runCode))
	srv.AddTool(&mcp.Tool{
		Name:        "read_output",
		Description: "Read more of the output of an earlier run_code call whose result has output_cut. Give the line to start from, or a text to find; with both, the search starts at that line. Shows about 10 KB.",
		InputSchema: object{"type": "object", "additionalProperties": false, "required": []string{"run"}, "properties": object{
			"run":       object{"type": "string", "description": "run from that result"},
			"from_line": object{"type": "integer", "minimum": 1},
			"find":      object{"type": "string", "description": "Show the lines that contain this text"}}},
		Annotations: &mcp.ToolAnnotations{Title: "Read a run's full output", ReadOnlyHint: true, OpenWorldHint: &no},
	}, handle(s.readOutput))
	return srv
}

// handle turns errors into results that the AI can read and act on.
func handle[T any](f func(context.Context, T) ([]mcp.Content, error)) mcp.ToolHandler {
	return func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in T
		d := json.NewDecoder(bytes.NewReader(r.Params.Arguments))
		d.DisallowUnknownFields()
		err := d.Decode(&in)
		if err == nil {
			var out []mcp.Content
			if out, err = f(ctx, in); err == nil {
				return &mcp.CallToolResult{Content: out}, nil
			}
		}
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}, nil
	}
}

func goodName(n string) bool {
	return filepath.IsLocal(n) && filepath.Clean(n) == n && n != "." && len(n) <= 500 && !strings.ContainsAny(n, "\x00\n\\") && utf8.ValidString(n)
}

func (s *server) runCode(ctx context.Context, in call) ([]mcp.Content, error) {
	l, ok := s.config.Languages[in.Language]
	if !ok {
		return nil, fmt.Errorf("language %q is not available; use one of: %s", in.Language, strings.Join(s.config.names(), ", "))
	}
	if strings.TrimSpace(in.Code) == "" {
		return nil, errors.New("code is empty")
	}
	if in.Session != "" {
		s.mu.Lock()
		image := s.sessions[in.Session]
		s.mu.Unlock()
		if image == "" {
			return nil, errNoSession
		}
		if image != l.Image {
			return nil, fmt.Errorf("this session is for %s; start another one for %s", strings.Join(s.languagesOf(image), " and "), in.Language)
		}
	}
	limit := s.config.time
	if in.Seconds < 0 {
		return nil, errors.New("seconds has to be 1 or more")
	}
	if in.Seconds > 0 {
		limit = min(limit, time.Duration(min(in.Seconds, 1<<30))*time.Second)
	}

	s.busy.Add(1)
	defer s.busy.Done()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
	dir, err := os.MkdirTemp("", "box-mcp-") // only root can look inside
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, err
	}
	code, out := filepath.Join(dir, "code"), filepath.Join(dir, "out")
	if err := errors.Join(os.Mkdir(code, 0o700), os.Mkdir(out, 0o700)); err != nil {
		return nil, err
	}
	if err := writeInput(code, l.File, in); err != nil {
		return nil, err
	}
	common := []string{"--json", "--code", code, "--out", out, "-i"}
	var args []string
	if in.Session != "" {
		args = append(append([]string{"session", "run", "--time", limit.String()}, common...), in.Session)
		if l.keeps() {
			args = slices.Insert(args, 2, "--keep")
		}
		args = append(args, l.Run...)
	} else {
		args = append(append([]string{"run", "--container=false"}, common...), s.config.options("--time", limit.String(), "--entrypoint", l.Run[0], l.Image)...)
		args = append(args, l.Run[1:]...)
	}
	res, err := s.start(ctx, append(args, l.File), in.Input)
	if err != nil {
		return nil, err
	}
	if res.Run != "" {
		s.mu.Lock()
		s.runs[res.Run] = true
		if res.Over {
			delete(s.sessions, in.Session)
		}
		s.mu.Unlock()
	}
	return s.show(res, out)
}

func writeInput(code, main string, in call) error {
	if len(in.Files) > maxFiles {
		return fmt.Errorf("at most %d files", maxFiles)
	}
	root, err := os.OpenRoot(code)
	if err != nil {
		return err
	}
	defer root.Close()
	total := 0
	for _, f := range append([]file{{Name: main, Content: in.Code}}, in.Files...) {
		if !goodName(f.Name) {
			return fmt.Errorf("file name %q: use a path inside the current folder, such as data/a.csv", f.Name)
		}
		b := []byte(f.Content)
		switch f.Encoding {
		case "", "text":
		case "base64":
			if b, err = base64.StdEncoding.DecodeString(f.Content); err != nil {
				return fmt.Errorf("file %q is not valid base64: %w", f.Name, err)
			}
		default:
			return fmt.Errorf("file %q: encoding is text or base64", f.Name)
		}
		if total += len(b); total > maxInput {
			return fmt.Errorf("code and files together can have at most %d MB", maxInput>>20)
		}
		if err := root.MkdirAll(filepath.Dir(f.Name), 0o755); err != nil {
			return fmt.Errorf("file %q: %w", f.Name, err)
		}
		w, err := root.OpenFile(f.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file %q is there twice (the code itself is %s)", f.Name, main)
		}
		if err != nil {
			return fmt.Errorf("file %q: %w", f.Name, err)
		}
		if _, err = w.Write(b); errors.Join(err, w.Close()) != nil {
			return err
		}
	}
	return nil
}

// start runs box and reads its result. If the app no longer wants it, box is asked to stop, and then told to.
func (s *server) start(ctx context.Context, args []string, input string) (*protocol.Result, error) {
	cmd := exec.Command(s.box, args...)
	var out, complaints bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(input), &out, &complaints
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a Ctrl-C for the app is handled here
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
			return
		case <-ctx.Done():
		case <-s.ctx.Done():
		}
		for range 2 {
			cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
				return
			case <-time.After(stopPatience):
			}
		}
	}()
	werr := cmd.Wait()
	close(done)
	if err := cmp.Or(ctx.Err(), s.ctx.Err()); err != nil {
		return nil, err
	}
	res := &protocol.Result{}
	if err := json.Unmarshal(out.Bytes(), res); err != nil {
		return nil, fmt.Errorf("box failed: %w: %s", errors.Join(werr, err), strings.TrimSpace(complaints.String()))
	}
	return res, nil
}

func (s *server) show(res *protocol.Result, out string) ([]mcp.Content, error) {
	a := answer{Result: *res}
	if a.Cut != nil {
		if a.Cut.See != "" { // a command for people, which an AI has no use for
			for _, t := range []*string{&a.Stdout, &a.Stderr} {
				*t = strings.Replace(*t, "for more: "+a.Cut.See+" ...]", "for more, use read_output ...]", 1)
			}
		}
		a.Cut = &protocol.CutOutput{Stdout: a.Cut.Stdout, Stderr: a.Cut.Stderr}
	}
	var images []mcp.Content
	texts := 0
	for _, f := range res.Files {
		n := shownFile{SavedFile: f}
		if f.Size <= showImage {
			b, err := os.ReadFile(filepath.Join(out, f.Name))
			if err != nil {
				return nil, err
			}
			kind := http.DetectContentType(b)
			switch {
			case kind == "image/png" || kind == "image/jpeg" || kind == "image/webp" || kind == "image/gif":
				if len(images) < showImages {
					images = append(images, &mcp.ImageContent{Data: b, MIMEType: kind})
					n.Shown = fmt.Sprintf("as image %d", len(images))
				}
			case len(b) <= showText && texts+len(b) <= showTexts && utf8.Valid(b) && !bytes.ContainsRune(b, 0):
				texts += len(b)
				n.Text = string(b)
			}
		}
		if n.Text == "" && n.Shown == "" && f.Size > 0 {
			n.Shown = "no: too large, too many, or not text"
		}
		a.Files = append(a.Files, n)
	}
	if s.save != nil && len(res.Files) > 0 {
		var err error
		if a.Saved, err = s.save.keep(res.Run, out, res.Files); err != nil {
			a.Warnings = append(a.Warnings, "the files could not be saved for the user: "+err.Error())
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(a); err != nil {
		return nil, err
	}
	return append([]mcp.Content{&mcp.TextContent{Text: strings.TrimSpace(b.String())}}, images...), nil
}

type question struct {
	Run  string `json:"run"`
	From int    `json:"from_line"`
	Find string `json:"find"`
}

func (s *server) readOutput(_ context.Context, q question) ([]mcp.Content, error) {
	s.mu.Lock()
	known := s.runs[q.Run]
	s.mu.Unlock()
	if !known {
		return nil, errors.New("no such run here; use the value of run from a run_code result in this session")
	}
	var text []byte
	for _, p := range []string{history.LogPath(q.Run) + ".1", history.LogPath(q.Run)} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		text = append(text, b...)
	}
	if text == nil {
		return nil, errors.New("there is no more output of this run: its result showed all of it, or it was removed since")
	}
	var b strings.Builder
	n, shown := 0, 0
	for line := range bytes.Lines(text) {
		n++
		if n < q.From || q.Find != "" && !bytes.Contains(line, []byte(q.Find)) {
			continue
		}
		if b.Len() >= showOutput {
			fmt.Fprintf(&b, "[... more from line %d ...]\n", n)
			return []mcp.Content{&mcp.TextContent{Text: b.String()}}, nil
		}
		shown++
		line = bytes.TrimRight(line, "\r\n")
		if len(line) > 2000 {
			at := 0 // a long line is shown around what was looked for
			if q.Find != "" {
				at = max(0, bytes.Index(line, []byte(q.Find))-1000)
			}
			line = append(bytes.Clone(line[at:min(len(line), at+2000)]), fmt.Sprintf(" [... line has %d bytes]", len(line))...)
		}
		fmt.Fprintf(&b, "%d: %s\n", n, strings.ToValidUTF8(string(line), "\ufffd"))
	}
	if shown == 0 {
		return nil, fmt.Errorf("nothing found; the output has %d lines", n)
	}
	return []mcp.Content{&mcp.TextContent{Text: b.String()}}, nil
}
