// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/packages"
	"github.com/DiegoFHG/box/internal/protocol"
)

const configPath = "/etc/box/mcp.yaml"

type language struct {
	Image string   `yaml:"image"`
	File  string   `yaml:"file"` // the name that the code gets
	Run   []string `yaml:"run"`  // the command before that name
	Note  string   `yaml:"note"` // for the AI, for example which libraries there are
}

// config says what an AI may use. What it leaves out comes from box's own policy file.
type config struct {
	Languages map[string]language `yaml:"languages"`
	Limits    struct {
		Memory string  `yaml:"memory"`
		CPUs   float64 `yaml:"cpus"`
		PIDs   int64   `yaml:"pids"`
		Time   string  `yaml:"time"`
	} `yaml:"limits"`
	Network struct {
		Mode  string   `yaml:"mode"`
		Allow []string `yaml:"allow"`
		Block []string `yaml:"block"`
	} `yaml:"network"`
	Packages map[string]choice `yaml:"packages"` // by language; none unless given
	Runs     int               `yaml:"runs"`     // at the same time
	Sessions *int              `yaml:"sessions"` // open at the same time; 0 for none
	Idle     string            `yaml:"idle"`     // after which an unused session ends

	time    time.Duration
	network string // for people and AIs
	memory  int64
	sets    map[string]*packages.Set // by image
}

var defaults = map[string]language{
	"python":     {Image: "python:3.13-slim", File: "main.py", Run: []string{"python3"}, Note: "only the standard library"},
	"javascript": {Image: "node:22-slim", File: "main.mjs", Run: []string{"node"}, Note: "Node.js modules with import, without packages"},
	"shell":      {Image: "python:3.13-slim", File: "main.sh", Run: []string{"bash"}, Note: "bash on Debian, with python3"},
}

var languageName = regexp.MustCompile(`^[a-z][a-z0-9_+-]{0,30}$`)

func readConfig(file string) (*config, error) {
	c := &config{}
	b, err := readRootFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(c); err != nil && err != io.EOF {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(c.Languages) == 0 {
		c.Languages = nil
	}
	if c.Runs == 0 {
		c.Runs = 4
	}
	if c.Runs < 1 || c.Runs > 100 {
		return nil, fmt.Errorf("%s: runs: use a number from 1 to 100", file)
	}
	if c.Sessions == nil {
		c.Sessions = new(int)
		*c.Sessions = 4
	}
	if *c.Sessions < 0 || *c.Sessions > 100 {
		return nil, fmt.Errorf("%s: sessions: use a number from 0 to 100", file)
	}
	if c.Idle == "" {
		c.Idle = "15m"
	}
	if c.Limits.Time == "" {
		c.Limits.Time = "30s"
	}
	if len(c.Network.Allow) > 0 && c.Network.Mode != "" && c.Network.Mode != "list" || c.Network.Mode == "list" && len(c.Network.Allow) == 0 {
		return nil, fmt.Errorf("%s: network: allow goes with mode list", file)
	}
	if c.Languages == nil {
		c.Languages = maps.Clone(defaults)
		for n := range c.Packages {
			if l, ok := c.Languages[n]; ok {
				l.Note = "" // the list says it
				c.Languages[n] = l
			}
		}
	}
	for name, l := range c.Languages {
		if !languageName.MatchString(name) || l.Image == "" || len(l.Run) == 0 || l.File == "" || l.File != path.Base(l.File) || l.File == "out" || !goodName(l.File) {
			return nil, fmt.Errorf("%s: language %q needs a simple name, an image, a file name and a command to run it with", file, name)
		}
		// box itself says what is wrong with the rest, now and not when the AI first runs something.
		o, err := options.Parse(append([]string{"--json", "--container=false"}, c.options("", l.Image)...))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if s, err := options.ParseSession(c.options("", "--idle", c.Idle, l.Image)); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		} else if s.Idle == 0 {
			return nil, fmt.Errorf("%s: idle cannot be unlimited", file)
		}
		if o.Time <= 0 {
			return nil, fmt.Errorf("%s: limits: time cannot be unlimited", file)
		}
		c.time, c.memory, c.network = o.Time, o.Memory, o.Net
		if o.Net == "list" {
			var names []string
			for _, d := range o.Allow {
				names = append(names, d.String())
			}
			c.network = "only " + strings.Join(names, ", ")
		}
	}
	if err := c.readPackages(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// readRootFile refuses a file that somebody other than root could change, also by replacing a folder on the way.
func readRootFile(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return nil, err
	}
	for p := real; ; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if s := st.Sys().(*syscall.Stat_t); s.Uid != 0 || st.Mode().Perm()&0o022 != 0 && st.Mode()&os.ModeSticky == 0 {
			return nil, fmt.Errorf("%s: only root may be able to change %s", file, p)
		}
		if p == "/" {
			break
		}
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// keeps tells whether variables of this language stay in a session.
func (l language) keeps() bool { return len(l.Run) == 1 && protocol.Keepable(l.Run[0]) }

func (c *config) names() []string { return slices.Sorted(maps.Keys(c.Languages)) }

// options are the arguments for box that say what the AI may use with this image.
func (c *config) options(image string, more ...string) []string {
	a := []string{"--time", c.Limits.Time}
	if c.Limits.Memory != "" {
		a = append(a, "--memory", c.Limits.Memory)
	}
	if c.Limits.CPUs != 0 {
		a = append(a, "--cpus", strconv.FormatFloat(c.Limits.CPUs, 'f', -1, 64))
	}
	if c.Limits.PIDs != 0 {
		a = append(a, "--pids", strconv.FormatInt(c.Limits.PIDs, 10))
	}
	if c.Network.Mode != "" && c.Network.Mode != "list" {
		a = append(a, "--net", c.Network.Mode)
	}
	for _, d := range c.Network.Allow {
		a = append(a, "--allow-net", d)
	}
	for _, d := range c.Network.Block {
		a = append(a, "--block-net", d)
	}
	return append(append(a, c.withSet(image)...), more...)
}
