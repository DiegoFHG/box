// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package recipe

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LockName is written next to the recipe, and belongs into version control with it.
const LockName = "box.lock"

// Lock holds the exact versions of a build. Each part is used as long as the recipe asks for the same.
type Lock struct {
	Note   string `json:"note"`
	From   string `json:"from"`
	Digest string `json:"digest,omitempty"` // of that image; none for one that was built here
	System Part   `json:"system,omitzero"`
	Python Part   `json:"python,omitzero"`
	Node   Part   `json:"node,omitzero"`
}

// Part is for one installer.
type Part struct {
	Asked []string        `json:"asked"`
	Exact []string        `json:"exact,omitempty"`
	Tree  json.RawMessage `json:"tree,omitempty"` // for npm, its package-lock.json
}

const lockNote = "Made by box build: the exact versions in this image. To get newer ones: box build --update"

var (
	digestRule = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	pythonRule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*(==[a-zA-Z0-9.!+_-]+| @ https?://[^\s]+) --hash=sha256:[0-9a-f]{64}$`)
)

// ReadLock returns an empty lock if there is none.
func ReadLock(root *os.Root) (*Lock, error) {
	l := &Lock{}
	b, err := readFile(root, LockName)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err == nil {
		err = json.Unmarshal(b, l)
	}
	if err == nil && (l.Digest != "" && !digestRule.MatchString(l.Digest) || CheckSystem(l.System.Exact) != nil || CheckPython(l.Python.Exact) != nil) {
		err = errors.New("it was changed by hand")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w. To make a new one: box build --update", LockName, err)
	}
	return l, nil
}

// Fits tells whether the part has the versions for this list.
func (p Part) Fits(asked []string) bool {
	return slices.Equal(p.Asked, asked) && (p.Exact != nil || p.Tree != nil)
}

// CheckSystem and CheckPython look at lists that come from a sandbox or a project.
func CheckSystem(list []string) error { return all(systemRule, list) }

func CheckPython(list []string) error { return all(pythonRule, list) }

func all(rule *regexp.Regexp, list []string) error {
	for _, p := range list {
		if !rule.MatchString(p) {
			return fmt.Errorf("%.200q is not a package with its exact version", p)
		}
	}
	return nil
}

// PackageJSON is the package.json that belongs to a package-lock.json.
func PackageJSON(tree []byte) ([]byte, error) {
	var t struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(tree, &t); err != nil {
		return nil, err
	}
	if t.Packages[""] == nil {
		return nil, errors.New("npm left no list of what it installed")
	}
	return t.Packages[""], nil
}

// Write puts the lock next to the recipe, for the owner of that folder.
func (l *Lock) Write(root *os.Root) error {
	l.Note = lockNote
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if old, err := readFile(root, LockName); err == nil && string(old) == string(b) {
		return nil
	}
	const tmp = "." + LockName + ".new"
	root.Remove(tmp)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if st, serr := root.Stat("."); serr == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			err = errors.Join(err, f.Chown(int(s.Uid), int(s.Gid)))
		}
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return root.Rename(tmp, LockName)
}

// Lines splits what a sandbox wrote.
func Lines(b []byte) []string {
	return strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' })
}
