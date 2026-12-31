// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package recipe reads what box build makes an image from: box.yaml, and box.lock with the exact versions.
package recipe

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const (
	FileName = "box.yaml"
	AppDir   = "/app" // where copy puts a folder that is given without a place
	maxFile  = 1 << 20
)

// Recipe is a box.yaml. It comes with a project, so it gets no say in limits, network or folders outside the project:
// those come from the command line.
type Recipe struct {
	From    string            `yaml:"from"`
	System  []string          `yaml:"system"`
	Python  listOrFile        `yaml:"python"`
	Node    []string          `yaml:"node"`
	Copy    copies            `yaml:"copy"`
	Run     lines             `yaml:"run"`
	Env     map[string]string `yaml:"env"`
	Workdir string            `yaml:"workdir"`
	Command words             `yaml:"command"`
}

// Copy is one folder or file of the project, and its place in the image.
type Copy struct{ From, To string }

type (
	copies     []Copy
	lines      []string
	words      []string
	listOrFile struct {
		List []string
		File string
	}
)

func (c *copies) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*c = copies{{n.Value, AppDir}}
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return errors.New("copy: use a folder, such as ./app, or places, such as {./app: /srv/app}")
	}
	for i := 0; i < len(n.Content); i += 2 {
		*c = append(*c, Copy{n.Content[i].Value, n.Content[i+1].Value})
	}
	return nil
}

func (l *lines) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = lines{n.Value}
		return nil
	}
	return n.Decode((*[]string)(l))
}

func (w *words) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*w = strings.Fields(n.Value)
		if strings.ContainsAny(n.Value, "'\"\\$;&|<>*`") {
			*w = words{"sh", "-c", n.Value}
		}
		return nil
	}
	return n.Decode((*[]string)(w))
}

func (l *listOrFile) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		l.File = n.Value
		return nil
	}
	return n.Decode(&l.List)
}

var (
	systemRule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+.:~_=-]*$`)
	envRule    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Read reads a recipe from a file in the project's folder.
func Read(root *os.Root, name string) (*Recipe, error) {
	b, err := readFile(root, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("there is no %s in this folder; it says what goes into the image", name)
	}
	if err != nil {
		return nil, err
	}
	r := &Recipe{}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(r); err != nil && err != io.EOF {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if r.Python.File != "" {
		b, err := readFile(root, r.Python.File)
		if err != nil {
			return nil, fmt.Errorf("%s: python: %w", name, err)
		}
		for s := bufio.NewScanner(bytes.NewReader(b)); s.Scan(); {
			line, _, _ := strings.Cut(" "+s.Text(), " #")
			if line = strings.TrimSpace(line); line != "" {
				r.Python.List = append(r.Python.List, line)
			}
		}
	}
	if err := r.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return r, nil
}

func (r *Recipe) check() error {
	if r.From == "" {
		return errors.New("from is missing: the image to start with, for example python:3.13-slim")
	}
	for _, p := range r.System {
		if !systemRule.MatchString(p) {
			return fmt.Errorf("system: %q is not the name of a package", p)
		}
	}
	for what, list := range map[string][]string{"python": r.Python.List, "node": r.Node} {
		for _, p := range list {
			if p == "" || strings.HasPrefix(p, "-") || strings.ContainsFunc(p, unicode.IsControl) {
				return fmt.Errorf("%s: %q: use a name, with a version if you like, such as %s", what, p, map[string]string{"python": "pandas==2.3.3", "node": "lodash@4"}[what])
			}
		}
	}
	for i, c := range r.Copy {
		if !path.IsAbs(c.To) || path.Clean(c.To) == "/" {
			return fmt.Errorf("copy: %q: use a full path in the image, such as /srv/app", c.To)
		}
		r.Copy[i].To = path.Clean(c.To)
		r.Copy[i].From = path.Clean(c.From)
	}
	for k, v := range r.Env {
		if !envRule.MatchString(k) || strings.Contains(v, "\x00") {
			return fmt.Errorf("env: %q is not the name of a variable", k)
		}
	}
	if r.Workdir == "" && slices.ContainsFunc(r.Copy, func(c Copy) bool { return c.To == AppDir }) {
		r.Workdir = AppDir
	}
	if r.Workdir != "" && !path.IsAbs(r.Workdir) {
		return fmt.Errorf("workdir: %q: use a full path", r.Workdir)
	}
	return nil
}

// Variables are those of env, in a fixed order.
func (r *Recipe) Variables() (all []string) {
	for _, k := range slices.Sorted(maps.Keys(r.Env)) {
		all = append(all, k+"="+r.Env[k])
	}
	return all
}

func readFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 20*maxFile {
		return nil, fmt.Errorf("%s is not an ordinary file, or too large", name)
	}
	return io.ReadAll(f)
}
