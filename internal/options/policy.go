// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package options

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"go.yaml.in/yaml/v3"
)

const defaultPolicy = "/etc/box/policy.yaml"

// policy changes the defaults. Options on the command line win over it, except that
// block always adds to what is blocked. Host folders are left out on purpose: only -v shares them.
type policy struct {
	Profile string `yaml:"profile"`
	Limits  struct {
		Memory, Disk, Time string
		CPUs               float64 `yaml:"cpus"`
		PIDs               int64   `yaml:"pids"`
	} `yaml:"limits"`
	Network struct {
		Mode  string   `yaml:"mode"`
		Allow []string `yaml:"allow"`
		Block []string `yaml:"block"`
		DNS   string   `yaml:"dns"`
	} `yaml:"network"`
	Trace struct {
		Files bool `yaml:"files"`
	} `yaml:"trace"`
	KVM      bool      `yaml:"kvm"`
	Kill     *[]string `yaml:"kill"`     // the complete list of rules that kill
	Programs []string  `yaml:"programs"` // as with --only-program
	Folders  any       `yaml:"folders"`
	Volumes  any       `yaml:"volumes"`
}

func readPolicy(path string, optional bool) (p policy, err error) {
	b, err := os.ReadFile(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true) // a misspelt rule must not be ignored
	if err := d.Decode(&p); err != nil && err != io.EOF {
		return p, fmt.Errorf("policy %s: %w", path, err)
	}
	if p.Folders != nil || p.Volumes != nil {
		return p, fmt.Errorf("policy %s: host folders cannot be set here; share each one with -v", path)
	}
	bad := func(what, value, use string) error {
		return fmt.Errorf("policy %s: %s: %q; use %s", path, what, value, use)
	}
	switch p.Profile {
	case "", "function", "container", "strict":
	default:
		return p, bad("profile", p.Profile, "function, container or strict")
	}
	switch n := p.Network; {
	case n.Mode != "" && n.Mode != "off" && n.Mode != "internet" && n.Mode != "list":
		return p, bad("network mode", n.Mode, "off, internet or list")
	case n.Mode == "list" && len(n.Allow) == 0:
		return p, fmt.Errorf("policy %s: network mode list needs at least one entry under allow", path)
	case n.Mode != "list" && len(n.Allow) > 0:
		return p, fmt.Errorf("policy %s: allow only works with network mode list", path)
	}
	if p.Kill != nil {
		for _, k := range *p.Kill {
			if RuleNames[k] == nil {
				return p, bad("kill", k, "ptrace, lost-events or launch-rate")
			}
		}
	}
	return p, nil
}
