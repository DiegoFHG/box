// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package protocol holds what box and its helper tell each other: events, rules and limits.
package protocol

import (
	"time"
)

// This file is part of both programs: box, and the small helper that box carries inside itself.
// The helper is the watcher, the guard, and the program that waits in a ready sandbox. It is separate
// because every sandbox has its own copies running, and box itself would take several times the memory.

const (
	// One run cannot fill the disk.
	MaxHistory  = 16 << 20
	MaxLookups  = 4 << 20
	MaxArgsText = 4096
)

const EmptyDir = "/var/lib/box/empty"

// Event is one line of a run's history. Text in it may come from the sandbox, so it is untrusted.
type Event struct {
	Time   int64    `json:"time"` // nanoseconds, by this server's clock
	Type   string   `json:"type"` // start, exec, connect, open, ptrace, lookup, lost, full, alert, kill, end
	PID    int32    `json:"pid,omitempty"`
	Parent int32    `json:"parent,omitempty"`
	By     string   `json:"by,omitempty"` // program name inside the sandbox
	Path   string   `json:"path,omitempty"`
	Args   []string `json:"args,omitempty"`
	Cut    bool     `json:"cut,omitempty"` // Args or Path were shortened
	Proto  string   `json:"proto,omitempty"`
	Addr   string   `json:"addr,omitempty"`
	Name   string   `json:"name,omitempty"`
	Result string   `json:"result,omitempty"`
	Count  uint64   `json:"count,omitempty"`
	Code   *int     `json:"code,omitempty"`
	Why    Ending   `json:"why,omitempty"`    // on the last line
	Memory int64    `json:"memory,omitempty"` // on the last line: the most the sandbox used, in bytes
	Run    *RunInfo `json:"run,omitempty"`

	First    bool // the program the user asked for
	Original bool // its file is unchanged from the image
}

type RunInfo struct {
	Image    string   `json:"image"`
	Args     []string `json:"args,omitempty"`
	Profile  string   `json:"profile"`
	Net      string   `json:"net"`
	Allow    []string `json:"allow,omitempty"`
	Files    bool     `json:"files,omitempty"`
	Kill     []string `json:"kill,omitempty"`
	Name     string   `json:"name,omitempty"`
	Join     []string `json:"join,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	Code     string   `json:"code,omitempty"`
	Packages string   `json:"packages,omitempty"`
	Folders  []string `json:"folders,omitempty"`
	Only     []string `json:"only_programs,omitempty"`
}

// WatchConfig is what the watcher needs to know about its run.
type WatchConfig struct {
	Resolver string // empty when the network is off
	Kill     map[Rule]bool
	Programs []string
	Loading  bool // report when the program first waits for its input
	Session  bool // the first program is box's own, which runs all others
	Held     bool // the first program is box's own waiting one, and the next is the user's
}

// Command is what box's own program inside receives.
type Command struct {
	Args  []string
	Env   []string
	Dir   string
	Stdin bool
	Work  bool   // start in WorkInside, after copying CodeInside there
	Large bool   // an installation: LargeFiles instead of the usual limits
	Mark  string // if set, send the files of OutInside through standard output at the end, after this mark
}

// Places inside a function.
const (
	CodeInside = "/code"
	WorkInside = "/work"
	OutInside  = "/work/out"
)

// Limits on the files handed back.
const (
	MaxFiles     = 1000
	MaxFileBytes = 256 << 20
)

// FileLimits says what a stream of files may hold.
type FileLimits struct {
	Files int
	Bytes int64
	Links bool
}

var (
	OutFiles   = FileLimits{Files: MaxFiles, Bytes: MaxFileBytes}
	CodeFiles  = FileLimits{Files: MaxFiles, Bytes: MaxFileBytes, Links: true}
	LargeFiles = FileLimits{Files: 300_000, Bytes: 8 << 30, Links: true} // for installed packages
)

// FileHeader comes before each file that is handed back, itself after its length in 4 bytes. A header
// without a name ends the list; Size is then the number of files that were left out.
type FileHeader struct {
	Name string
	Size int64
	Run  bool   // may be run as a program
	Link string `json:",omitempty"` // where it leads; only on the way in
}

// Ending says why a run ended, for programs that read it.
type Ending string

const (
	EndFinished Ending = "finished"
	EndTimeout  Ending = "timeout"
	EndMemory   Ending = "memory"
	EndRule     Ending = "killed_by_rule"
	EndStopped  Ending = "stopped" // somebody asked for it
	EndStart    Ending = "not_started"
	EndBox      Ending = "box_failed"
)

// A rule is why a sandbox was killed. It travels as one byte, and then as the guard's exit code.
type Rule byte

const (
	RuleNone Rule = iota // the watcher's regular sign of life
	RuleWatcherGone
	RuleWatcherHung
	RuleBoxGone
	RulePtrace
	RuleLost
	RuleRate
	RuleProgram
	RuleFull
	RuleFirewall // found by box itself, like the next
	RuleGVisor
	RuleEnd
	StreamCut   // not a rule: comes before StreamEnded unless the program itself ended with code 159
	StreamEnded // not a rule: the sandbox closed its event stream, as it does when it exits
)

const (
	GuardBase   = 20 // exit codes below this mean that no rule was broken
	CutCode     = 10 // the guard saw StreamCut
	KilledCode  = 123
	Heartbeat   = 500 * time.Millisecond
	HungAfter   = 5 * time.Second
	ExitWithin  = 5 * time.Second // from the end of the event stream to the end of the sandbox
	MaxLaunches = 100             // a second
)

var RuleText = map[Rule]string{
	RuleWatcherGone: "watcher: it stopped, so the run could not be recorded",
	RuleWatcherHung: "watcher: it stopped responding, so the run could not be recorded",
	RuleBoxGone:     "box: it was stopped",
	RulePtrace:      "ptrace: a program tried to control another process",
	RuleLost:        "lost-events: some actions could not be recorded",
	RuleRate:        "launch-rate: more than 100 programs in one second",
	RuleProgram:     "program: it is not on the --only-program list, or was changed during the run",
	RuleFirewall:    "firewall: the server's firewall no longer has this sandbox's rules",
	RuleGVisor:      "gvisor: gVisor itself did something it never should, so Linux stopped it",
	RuleFull:        "lost-events: the history is full",
}
