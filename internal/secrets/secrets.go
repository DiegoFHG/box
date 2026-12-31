// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package secrets keeps keys for the outside world, and puts them into requests outside the sandbox.
package secrets

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	dir       = "/var/lib/box/secrets"
	minLength = 8
	maxLength = 8 << 10
)

// Headers are where a key goes unless its secret says otherwise. Any place that an API might show to others, such
// as a name or a comment, would let code publish the key.
var Headers = []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "X-Auth-Token", "X-Auth-Key", "Private-Token"}

// Host is a place that may get the key. It is always asked over HTTPS.
type Host struct {
	Name string `json:"name"`
	Port uint16 `json:"port"`
}

func (h Host) String() string { return h.Name + ":" + strconv.Itoa(int(h.Port)) }

// Matches also knows names that begin with a star, for the buckets of one storage service.
func (h Host) Matches(name string, port uint16) bool {
	rest, many := strings.CutPrefix(h.Name, "*")
	return h.Port == port && (h.Name == name || many && len(name) > len(rest) && strings.HasSuffix(name, rest))
}

// Secret is one key, or what belongs to it.
type Secret struct {
	Name    string    `json:"name"`
	Items   []Item    `json:"items,omitempty"`
	File    string    `json:"file,omitempty"` // JSON; then the variable with this name says where it is
	Hosts   []Host    `json:"hosts"`
	Headers []string  `json:"headers,omitempty"` // instead of the usual ones
	Query   []string  `json:"query,omitempty"`
	Path    bool      `json:"path,omitempty"`
	Time    time.Time `json:"time"`
}

var (
	nameRule   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	hostRule   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)
	headerRule = regexp.MustCompile(`^[a-zA-Z0-9-]+$`)
	queryRule  = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
)

func ValidName(name string) bool { return nameRule.MatchString(name) }

func path(name string) string { return filepath.Join(dir, name+".json") }

// ParseHost reads HOST or HOST:PORT. Whether a star is right is for check to say.
func ParseHost(s string) (h Host, err error) {
	name, port, ok := strings.Cut(s, ":")
	n := uint64(443)
	if ok {
		n, err = strconv.ParseUint(port, 10, 16)
	}
	h = Host{strings.ToLower(name), uint16(n)}
	if err != nil || n == 0 || n == 53 || len(h.Name) > 253 || !hostRule.MatchString(strings.TrimPrefix(h.Name, "*.")) {
		return h, fmt.Errorf("%q: use a full host name, such as api.example.com, with :PORT if it is not 443", s)
	}
	return h, nil
}

func (s *Secret) check() error {
	if !ValidName(s.Name) {
		return fmt.Errorf("%q: use the name of a variable, such as EXAMPLE_API_KEY", s.Name)
	}
	if len(s.Hosts) == 0 {
		return errors.New("name the hosts that may get it, such as api.example.com")
	}
	if err := s.checkParts(); err != nil {
		return err
	}
	for _, h := range s.Hosts {
		if handsOut.MatchString(h.Name) {
			return fmt.Errorf("%s: this service hands out real keys, so code could get one there", h.Name)
		}
		// Only a key that is never sent may go to hosts that nobody has checked.
		if strings.HasPrefix(h.Name, "*") && (strings.Count(h.Name, ".") < 3 || slices.ContainsFunc(s.parts(), func(p *part) bool { return p.Use != forSign })) {
			return fmt.Errorf("%q: use full host names. A star works only for keys that sign requests, such as *.s3.eu-west-1.amazonaws.com", h.Name)
		}
	}
	for _, h := range s.Headers {
		if !headerRule.MatchString(h) || slices.ContainsFunc([]string{"Host", "Content-Length", "Transfer-Encoding", "Connection"}, func(n string) bool { return strings.EqualFold(n, h) }) {
			return fmt.Errorf("--header %q: use the name of a header, such as X-Api-Key", h)
		}
	}
	for _, q := range s.Query {
		if !queryRule.MatchString(q) {
			return fmt.Errorf("--query %q: use the name of a parameter, such as key", q)
		}
	}
	return nil
}

// Save keeps the secret for the runs that start from now on.
func (s *Secret) Save() error {
	if err := s.check(); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-") // readable by root only
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path(s.Name))
}

func Load(name string) (*Secret, error) {
	missing := fmt.Errorf("there is no secret %q; add it with: box secret add %s HOST", name, name)
	if !ValidName(name) {
		return nil, missing
	}
	b, err := os.ReadFile(path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, missing
	}
	s := &Secret{}
	if err == nil {
		err = json.Unmarshal(b, s)
	}
	if err == nil {
		err = s.check()
	}
	if err != nil {
		return nil, fmt.Errorf("secret %q: %w", name, err)
	}
	return s, nil
}

func List() (all []*Secret, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		s, lerr := Load(strings.TrimSuffix(filepath.Base(f), ".json"))
		if lerr != nil {
			err = errors.Join(err, lerr)
			continue
		}
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b *Secret) int { return cmp.Compare(a.Name, b.Name) })
	return all, err
}

func Remove(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("there is no secret %q", name)
	}
	err := os.Remove(path(name))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no secret %q", name)
	}
	return err
}

// Variables are what the sandbox gets for this secret.
func (s *Secret) Variables() (names []string) {
	for _, i := range s.Items {
		names = append(names, i.Var)
	}
	if s.File != "" {
		names = append(names, s.Name)
	}
	return names
}

// Reaches are all hosts that a run with this secret asks through box.
func (s *Secret) Reaches() []Host {
	if h, ok := s.tokenHost(); ok && !slices.Contains(s.Hosts, h) {
		return append(slices.Clone(s.Hosts), h)
	}
	return s.Hosts
}

// Names are the hosts for people, with the port only if it is an unusual one.
func (s *Secret) Names() (names []string) {
	for _, h := range s.Hosts {
		names = append(names, strings.TrimSuffix(h.String(), ":443"))
	}
	return names
}

// Plain tells whether this is one key that is sent as it is.
func (s *Secret) Plain() bool { return len(s.Items) == 1 && !isPEM(s.Items[0].Value) }

// Where says in words where the key is put.
func (s *Secret) Where() string {
	if !s.Plain() {
		return "right place, as each request needs it"
	}
	var parts []string
	if len(s.Headers) > 0 {
		parts = append(parts, "header "+strings.Join(s.Headers, " or "))
	}
	if len(s.Query) > 0 {
		parts = append(parts, "URL parameter "+strings.Join(s.Query, " or "))
	}
	if s.Path {
		parts = append(parts, "URL path")
	}
	if len(parts) == 0 {
		return "usual headers, such as Authorization"
	}
	return strings.Join(parts, ", or ")
}
