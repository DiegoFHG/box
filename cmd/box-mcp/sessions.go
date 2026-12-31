// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DiegoFHG/box/internal/state"
)

var errNoSession = errors.New("no such session here; it has ended or never existed. Start one with start_session")

func (s *server) languagesOf(image string) (names []string) {
	for _, n := range s.config.names() {
		if s.config.Languages[n].Image == image {
			names = append(names, n)
		}
	}
	return names
}

func (s *server) sessionTools(srv *mcp.Server) {
	var keep []string
	for _, n := range s.config.names() {
		if s.config.Languages[n].keeps() {
			keep = append(keep, n)
		}
	}
	kept := "Files in /work and /tmp and background programs"
	if len(keep) > 0 {
		kept += ", and the variables of " + strings.Join(keep, " and ") + ","
	}
	no := false
	copying := " With copy_of, the new one begins as an exact copy of another as it is now, for example to try something risky or two ways on from the same point."
	input := object{"language": object{"type": "string", "enum": s.config.names(), "description": "Needed unless copy_of is given. Languages with the same image can share a session."},
		"copy_of": object{"type": "string", "description": "A session to copy"}}
	if len(s.config.Secrets) > 0 { // box does not copy those
		copying = ""
		input = object{"language": object{"type": "string", "enum": s.config.names(), "description": "Languages with the same image can share a session."}}
	}
	srv.AddTool(&mcp.Tool{
		Name: "start_session",
		Description: "Start a sandbox that stays, for several run_code calls that build on each other. " + kept + " are kept between them. " +
			fmt.Sprintf("At most %d can be open, and one ends after %s without a call. All of a session shares one memory limit.", *s.config.Sessions, s.config.Idle) + copying +
			" The result has the session to give to run_code.",
		InputSchema: object{"type": "object", "additionalProperties": false, "properties": input},
		Annotations: &mcp.ToolAnnotations{Title: "Start a session", DestructiveHint: &no, OpenWorldHint: &no},
	}, handle(s.startSession))
	srv.AddTool(&mcp.Tool{
		Name:        "end_session",
		Description: "End a session that is no longer needed. All that it kept is gone.",
		InputSchema: object{"type": "object", "additionalProperties": false, "required": []string{"session"}, "properties": object{"session": object{"type": "string"}}},
		Annotations: &mcp.ToolAnnotations{Title: "End a session", OpenWorldHint: &no},
	}, handle(s.endSession))
}

type wanted struct {
	Language string `json:"language"`
	CopyOf   string `json:"copy_of"`
}

func (s *server) startSession(ctx context.Context, in wanted) ([]mcp.Content, error) {
	s.busy.Add(1)
	defer s.busy.Done()
	s.dropEnded()
	var args []string
	image := s.config.Languages[in.Language].Image
	switch {
	case (in.Language == "") == (in.CopyOf == ""):
		return nil, errors.New("give either language or copy_of")
	case in.CopyOf != "":
		s.mu.Lock()
		image = s.sessions[in.CopyOf]
		s.mu.Unlock()
		if image == "" {
			return nil, errNoSession
		}
		args = []string{"session", "copy", in.CopyOf}
	case image == "":
		return nil, fmt.Errorf("language %q is not available; use one of: %s", in.Language, strings.Join(s.config.names(), ", "))
	default:
		args = append([]string{"session", "start"}, s.config.options("--idle", s.config.Idle, image)...)
	}
	// The place is taken before the sandbox starts, so that calls at the same time cannot pass the limit.
	place := fmt.Sprintf("starting %p", &args)
	s.mu.Lock()
	full := len(s.sessions) >= *s.config.Sessions
	if !full {
		s.sessions[place] = ""
	}
	s.mu.Unlock()
	if full {
		return nil, fmt.Errorf("%d sessions are open, which is the most allowed here; end one with end_session", *s.config.Sessions)
	}
	cmd := exec.Command(s.box, args...)
	var complaints strings.Builder
	cmd.Stderr = &complaints
	out, err := cmd.Output()
	id := strings.TrimSpace(string(out))
	s.mu.Lock()
	delete(s.sessions, place)
	if err == nil {
		s.sessions[id] = image
	}
	s.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("the session did not start: %s", strings.TrimSpace(complaints.String()))
	}
	if ctx.Err() != nil { // nobody will learn its name
		s.end(id)
		return nil, ctx.Err()
	}
	b, err := json.Marshal(map[string]any{"session": id, "languages": s.languagesOf(image)})
	return []mcp.Content{&mcp.TextContent{Text: string(b)}}, err
}

// dropEnded forgets sessions that have ended by themselves.
func (s *server) dropEnded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, image := range s.sessions {
		if image != "" && !state.Alive(id) {
			delete(s.sessions, id)
		}
	}
}

func (s *server) end(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	exec.Command(s.box, "session", "stop", id).Run()
}

func (s *server) endSession(_ context.Context, in struct {
	Session string `json:"session"`
}) ([]mcp.Content, error) {
	s.dropEnded()
	s.mu.Lock()
	known := s.sessions[in.Session] != ""
	s.mu.Unlock()
	if !known {
		return nil, errNoSession
	}
	s.end(in.Session)
	return []mcp.Content{&mcp.TextContent{Text: "ended"}}, nil
}

// endSessions is for when the app is gone.
func (s *server) endSessions() {
	s.dropEnded()
	args := []string{"session", "stop"}
	for id := range s.sessions {
		args = append(args, id)
	}
	if len(args) > 2 {
		exec.Command(s.box, args...).Run()
	}
}
