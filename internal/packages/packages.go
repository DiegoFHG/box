// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package packages knows which sets of packages are installed on this server. A set belongs to one image, and
// sandboxes that ask for it see it read-only.
package packages

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	Dir    = "/var/lib/box/packages"
	Inside = "/packages"
)

// Set describes one that is installed.
type Set struct {
	Name     string    `json:"-"`
	Image    string    `json:"image"`
	Digest   string    `json:"digest"` // of that image: compiled packages fit only the image they were installed with
	Packages []string  `json:"packages"`
	File     string    `json:"file"`
	Time     time.Time `json:"time"`
}

var (
	nameRule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	fileRule = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func ValidName(name string) bool { return nameRule.MatchString(name) }

func infoPath(name string) string { return filepath.Join(Dir, name+".json") }

// Path is the image with the set's files.
func (s *Set) Path() string { return filepath.Join(Dir, s.File) }

func Load(name string) (*Set, error) {
	missing := fmt.Errorf("no package set %q is installed; see: box packages", name)
	if !ValidName(name) {
		return nil, missing
	}
	b, err := os.ReadFile(infoPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, missing
	}
	s := &Set{Name: name}
	if err == nil {
		err = json.Unmarshal(b, s)
	}
	if err == nil && !fileRule.MatchString(s.File) {
		err = errors.New("damaged")
	}
	if err != nil {
		return nil, fmt.Errorf("package set %q: %w", name, err)
	}
	return s, nil
}

func List() (all []*Set, err error) {
	found, err := filepath.Glob(filepath.Join(Dir, "*.json"))
	for _, f := range found {
		if s, err := Load(strings.TrimSuffix(filepath.Base(f), ".json")); err == nil {
			all = append(all, s)
		}
	}
	return all, err
}

// Save puts the set in place, for the runs that start from now on.
func (s *Set) Save() error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := infoPath(s.Name) + ".new"
	return errors.Join(os.WriteFile(tmp, b, 0o600), os.Rename(tmp, infoPath(s.Name)), tidy())
}

func Remove(name string) error {
	if _, err := Load(name); err != nil {
		return err
	}
	return errors.Join(os.Remove(infoPath(name)), tidy())
}

// tidy removes files that no set uses any more. Sandboxes that run keep theirs open.
func tidy() error {
	all, err := List()
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, s := range all {
		used[s.File] = true
	}
	entries, err := os.ReadDir(Dir)
	for _, e := range entries {
		if fileRule.MatchString(e.Name()) && !used[e.Name()] {
			err = errors.Join(err, os.Remove(filepath.Join(Dir, e.Name())))
		}
	}
	return err
}

// Installers are the programs that can install, by the word before the colon in pip:pandas.
var Installers = []string{"pip", "npm"}

// Full checks the names of packages and puts the installer before those without one.
func Full(list []string, installer string) (full []string, err error) {
	if len(list) == 0 {
		return nil, errors.New("name at least one package")
	}
	for _, p := range list {
		kind, name, ok := strings.Cut(p, ":")
		if !ok || kind != "pip" && kind != "npm" {
			if kind, name = installer, p; installer == "" {
				return nil, fmt.Errorf("package %q: say what installs it, for example pip:%s or npm:%s", p, p, p)
			}
		}
		if name == "" || strings.HasPrefix(name, "-") || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || r == '\'' || r == '"' }) {
			return nil, fmt.Errorf("package %q: use a name, with a version if you like, such as pip:pandas==2.3.3 or npm:lodash@4", p)
		}
		full = append(full, kind+":"+name)
	}
	return full, nil
}

// InstallerOf guesses from the name of an image.
func InstallerOf(image string) string {
	name, _, _ := strings.Cut(path.Base(image), ":")
	name, _, _ = strings.Cut(name, "@")
	return map[string]string{"python": "pip", "node": "npm"}[name]
}
