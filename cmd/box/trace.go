// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

func trace(args []string) (int, error) {
	list, raw, want := false, false, ""
	for _, a := range args {
		switch {
		case a == "-l" || a == "--list":
			list = true
		case a == "--json":
			raw = true
		case strings.HasPrefix(a, "-") || want != "":
			return 2, fmt.Errorf("unexpected %q; use: box trace [-l] [--json] [RUN]", a)
		default:
			want = a
		}
	}
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root to read histories; run it with sudo")
	}
	runs, err := history.Runs()
	if err != nil {
		return 125, err
	}
	if list {
		for _, r := range runs {
			first, err := history.FirstEvent(history.Path(r.ID))
			if err != nil || first.Run == nil {
				continue
			}
			status := "interrupted"
			if last, err := history.LastEvent(history.Path(r.ID)); err == nil && last.Type == "end" {
				status = history.Printable(last.Result, false)
			} else if state.Alive(r.ID) {
				status = "running"
			}
			fmt.Printf("%s  %s  %-22s %s\n", r.ID, r.Time.Local().Format("2006-01-02 15:04:05"), status, strings.TrimSpace(history.Printable(first.Run.Image, false)+"  "+first.Run.Name))
		}
		return 0, nil
	}
	id, err := history.Find(want)
	if err != nil {
		return 1, err
	}
	return 0, show(id, raw)
}

// show prints a history and follows it until the run ends.
func show(id string, raw bool) error {
	f, err := os.Open(history.Path(id))
	if err != nil {
		return err
	}
	defer f.Close()
	in := bufio.NewReaderSize(f, 64<<10)
	if e, err := history.LastEvent(f.Name()); err == nil && e.Type == "end" {
		sorted, err := sortedLines(in)
		if err != nil {
			return err
		}
		in = bufio.NewReader(sorted)
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	var start int64
	var part []byte
	last := false
	for {
		b, err := in.ReadBytes('\n')
		part = append(part, b...)
		if err == io.EOF {
			if err := out.Flush(); err != nil {
				return err
			}
			if last {
				fmt.Println("        this run was interrupted; `box clean` removes what it left")
				return nil
			}
			last = !state.Alive(id) // read once more, for lines written just before it ended
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err != nil {
			return err
		}
		line := part
		part = nil
		var e protocol.Event
		if json.Unmarshal(line, &e) != nil {
			fmt.Fprintf(out, "        unreadable line: %s\n", history.Printable(string(line), true))
			continue
		}
		if start == 0 {
			start = e.Time
		}
		if raw {
			out.Write(line)
		} else {
			fmt.Fprintln(out, describe(id, e, time.Duration(e.Time-start)))
		}
		if e.Type == "end" {
			return nil
		}
	}
}

// sortedLines puts a finished history in time order: box and the watcher write to it separately.
func sortedLines(r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	at := func(line []byte) int64 {
		var e struct{ Time int64 }
		json.Unmarshal(line, &e)
		return e.Time
	}
	type entry struct {
		time int64
		line []byte
	}
	all := make([]entry, len(lines))
	for i, l := range lines {
		all[i] = entry{at(l), l}
	}
	if len(all) > 2 { // the first line stays first and the end stays last
		sort.SliceStable(all[1:len(all)-2], func(i, j int) bool { return all[1+i].time < all[1+j].time })
	}
	var out bytes.Buffer
	for _, e := range all {
		out.Write(e.line)
	}
	return &out, nil
}

func describe(id string, e protocol.Event, at time.Duration) string {
	by := ""
	if e.PID != 0 {
		by = fmt.Sprintf("  by %s (%d)", history.Printable(e.By, true), e.PID)
	}
	line := func(what, text string) string { return fmt.Sprintf("%7.3fs  %-8s %s", at.Seconds(), what, text) }
	switch e.Type {
	case "start":
		if e.Run == nil {
			return line("start", "")
		}
		net := e.Run.Net
		if net == "list" {
			net = "only " + strings.Join(e.Run.Allow, ", ")
		}
		extra := ""
		if e.Run.KVM {
			extra += "  with KVM"
		}
		if len(e.Run.Join) > 0 {
			extra += "  joined: " + strings.Join(e.Run.Join, ", ")
		}
		if len(e.Run.Ports) > 0 {
			extra += "  ports: " + strings.Join(e.Run.Ports, ", ")
		}
		if len(e.Run.Secrets) > 0 {
			extra += "  secrets: " + strings.Join(e.Run.Secrets, ", ")
		}
		if len(e.Run.Folders) > 0 {
			extra += "  folders: " + history.Printable(strings.Join(e.Run.Folders, ", "), false)
		}
		return fmt.Sprintf("run %s  %s  %s  network: %s%s  %s", strings.TrimSpace(id+" "+e.Run.Name), history.Printable(e.Run.Image, false), e.Run.Profile, history.Printable(net, false), extra,
			time.Unix(0, e.Time).Local().Format("2006-01-02 15:04:05"))
	case "exec":
		words := make([]string, len(e.Args))
		for i, a := range e.Args {
			words[i] = history.Printable(a, true)
		}
		text := strings.Join(words, " ")
		if e.Path != "" && (len(e.Args) == 0 || e.Args[0] != e.Path) {
			text += "  [" + history.Printable(e.Path, true) + "]"
		}
		if e.Cut {
			text += " ..."
		}
		return line("exec", fmt.Sprintf("%s  (%d, from %d)", text, e.PID, e.Parent))
	case "connect":
		return line("connect", fmt.Sprintf("%s: %s%s", strings.TrimSpace(e.Proto+" "+history.Printable(e.Addr, false)), history.Printable(e.Result, false), by))
	case "open":
		return line("open", history.Printable(e.Path, true)+by)
	case "ptrace":
		return line("ptrace", strings.TrimSpace(fmt.Sprintf("%s process %d", history.Printable(e.Name, false), e.Count))+by)
	case "alert":
		return line("ALERT", history.Printable(e.Result, false))
	case "kill":
		if e.Path != "" {
			by += "  [" + history.Printable(e.Path, true) + "]"
		}
		return line("KILL", history.Printable(e.Result, false)+by)
	case "lookup":
		return line("lookup", history.Printable(e.Name, true)+": "+history.Printable(e.Result, false))
	case "request":
		return line("request", history.Printable(e.Proto+" https://"+e.Name, false)+": "+history.Printable(e.Result, false))
	case "lost":
		return line("LOST", fmt.Sprintf("%d events from %s were not recorded", e.Count, e.Name))
	case "full":
		return line("FULL", fmt.Sprintf("history is full; later %s were not kept", history.Printable(e.Name, false)))
	case "file":
		return line("file", fmt.Sprintf("handed back %s, %d bytes", history.Printable(e.Name, true), e.Count))
	case "command":
		words := make([]string, len(e.Args))
		for i, a := range e.Args {
			words[i] = history.Printable(a, true)
		}
		return line("command", e.Name+": "+strings.Join(words, " "))
	case "result":
		return line("result", e.Name+": "+history.Printable(e.Result, false))
	case "saved":
		return line("saved", history.Printable(e.Result, false))
	case "loaded":
		return line("loaded", history.Printable(e.Result, false))
	case "end":
		return line("end", history.Printable(e.Result, false))
	}
	return line(history.Printable(e.Type, true), "")
}
