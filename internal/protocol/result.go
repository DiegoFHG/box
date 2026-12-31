// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package protocol

// Result is what --json prints. Everything the program can influence is in stdout, stderr, blocked and files.
type Result struct {
	Session   string      `json:"session,omitempty"`
	Variables string      `json:"variables,omitempty"`     // with --keep: kept or lost
	Over      bool        `json:"session_ended,omitempty"` // no more commands can run in it
	Run       string      `json:"run,omitempty"`
	Ended     Ending      `json:"ended"`
	ExitCode  *int        `json:"exit_code"` // null if the program did not end by itself
	Message   string      `json:"message"`
	Stdout    string      `json:"stdout"`
	Stderr    string      `json:"stderr"`
	Cut       *CutOutput  `json:"output_cut,omitempty"`
	Seconds   float64     `json:"seconds"`
	MemoryMB  int64       `json:"peak_memory_mb,omitempty"`
	Network   string      `json:"network"`
	Blocked   []string    `json:"blocked,omitempty"`
	Warnings  []string    `json:"warnings,omitempty"`
	Files     []SavedFile `json:"files,omitempty"`
}

type CutOutput struct {
	Stdout int64  `json:"stdout_bytes"`
	Stderr int64  `json:"stderr_bytes"`
	See    string `json:"see,omitempty"`
}

type SavedFile struct {
	Name string `json:"name"`
	Size uint64 `json:"bytes"`
}
