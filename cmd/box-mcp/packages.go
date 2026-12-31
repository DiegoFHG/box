// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/DiegoFHG/box/internal/packages"
	"github.com/DiegoFHG/box/internal/protocol"
)

// choice is what the settings say under packages for one language: a list to install, or the name of a set that
// was installed with "box packages add".
type choice struct {
	list []string
	set  string
}

func (c *choice) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&c.set)
	}
	return n.Decode(&c.list)
}

// readPackages gives each image its set. Languages with the same image share it.
func (c *config) readPackages() error {
	c.sets = map[string]*packages.Set{}
	named := map[string]bool{}
	for _, n := range c.names() {
		want, ok := c.Packages[n]
		if !ok || len(want.list) == 0 && want.set == "" {
			continue
		}
		l := c.Languages[n]
		s := c.sets[l.Image]
		if s != nil && (want.set != "" || named[l.Image]) {
			return fmt.Errorf("packages: the languages with the image %s share one set, so name it only once", l.Image)
		}
		if s == nil {
			s = &packages.Set{Image: l.Image, Name: want.set}
			c.sets[l.Image], named[l.Image] = s, want.set != ""
		}
		if want.set != "" {
			if !packages.ValidName(want.set) {
				return fmt.Errorf("packages: %s: %q is not the name of a set", n, want.set)
			}
			continue
		}
		installer := map[string]string{"/.box/keep.py": "pip", "/.box/keep.js": "npm"}[protocol.Keeper(l.Run[0])]
		list, err := packages.Full(want.list, installer)
		if err != nil {
			return fmt.Errorf("packages: %s: %w", n, err)
		}
		for _, p := range list {
			if !slices.Contains(s.Packages, p) {
				s.Packages = append(s.Packages, p)
			}
		}
	}
	for n := range c.Packages {
		if _, ok := c.Languages[n]; !ok {
			return fmt.Errorf("packages: there is no language %q", n)
		}
	}
	for image, s := range c.sets {
		if s.Name == "" {
			short := strings.Trim(regexp.MustCompile(`[^a-zA-Z0-9.]+`).ReplaceAllString(path.Base(image), "-"), "-.")
			s.Name = fmt.Sprintf("mcp-%.30s-%x", short, sha256.Sum256([]byte(image)))[:min(63, len(short)+4+1+8)]
		}
	}
	return nil
}

// withSet adds the image's set to the options for box.
func (c *config) withSet(image string) []string {
	if s := c.sets[image]; s != nil {
		return []string{"--packages", s.Name}
	}
	return nil
}

// installed says what is missing, if anything.
func (c *config) installed(image string) error {
	s := c.sets[image]
	if s == nil {
		return nil
	}
	have, err := packages.Load(s.Name)
	if s.Packages == nil {
		return err // a set that the user looks after
	}
	if err != nil || !slices.Equal(have.Packages, s.Packages) {
		return errors.New("the packages for this language are not installed yet. The user has to run this once: sudo box-mcp check")
	}
	return nil
}

func (c *config) packagesText(image string) string {
	s := c.sets[image]
	if s == nil {
		return ""
	}
	list := s.Packages
	if list == nil {
		if have, err := packages.Load(s.Name); err == nil {
			list = have.Packages
		}
	}
	var names []string
	for _, p := range list {
		_, name, _ := strings.Cut(p, ":")
		names = append(names, name)
	}
	return "installed packages: " + strings.Join(names, ", ")
}

// install brings the set of an image up to what the settings say.
func (s *server) install(image string) error {
	set := s.config.sets[image]
	fmt.Println("installing", strings.Join(set.Packages, " "), "for", image)
	cmd := exec.Command(s.box, append([]string{"packages", "add", "--name", set.Name, image}, set.Packages...)...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return errors.New("the packages could not be installed; the reason is above")
	}
	return nil
}
