// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package secrets

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A secret is given as people have it: a key, the lines of an env file, or a JSON or PEM file. box looks for the parts
// that are secret, and the sandbox gets the same thing with stand-ins for those. How each request uses them is seen from
// the request, by the few standards there are: it holds the key, trades it for a token, or is signed with it. So this
// knows no companies, apart from a few names further down that save people from typing.

// Item is one variable.
type Item struct {
	Var    string `json:"var"`
	Value  string `json:"value"`
	Hidden bool   `json:"hidden,omitempty"`
}

// use is what a hidden part may be put into. Anything else would let code show it to others.
type use int

const (
	anywhere  use = iota // in the usual headers, and in requests for a token
	forTokens            // only in requests for a token, at the place that the file names
	forClaims            // signs what the code claims (JWT)
	forSign              // signs whole requests, and is never sent
)

type part struct {
	Name    string
	Value   string
	Use     use
	Standin string

	public crypto.PublicKey // of the stand-in
}

// pair are the keys that sign requests, as AWS Signature Version 4 wants them. Many storage services do too.
type pair struct{ id, secret, token *part }

var (
	secretName = regexp.MustCompile(`(?i)(key|secret|token|pass|credential|private)`)
	notSecret  = regexp.MustCompile(`(?i)(_type|_uri|_url|endpoint)$`)
	lineRule   = regexp.MustCompile(`^(export\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.*)$`)
	onlyLine   = regexp.MustCompile(`^(export\s+)?[A-Z][A-Z0-9_]*=[^=]`)
	pairRule   = regexp.MustCompile(`^(.*)ACCESS_KEY(_ID)?$`)
)

// Read takes what somebody gave to box.
func (s *Secret) Read(text string) error {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	s.Items, s.File = nil, ""
	switch {
	case strings.HasPrefix(text, "{"):
		if !json.Valid([]byte(text)) {
			return errors.New("this looks like a JSON file, but it is not complete or has mistakes")
		}
		s.File = text
		return nil
	case strings.HasPrefix(text, "-----BEGIN "), !isLines(text):
		s.Items = []Item{{s.Name, text, true}}
		return nil
	}
	section := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if section {
				return errors.New("there is more than one section; give the keys of one account only")
			}
			section = true
		}
		m := lineRule.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, v := m[2], m[3]
		if n := len(v); n > 1 && (v[0] == '"' || v[0] == '\'') && v[n-1] == v[0] {
			v = v[1 : n-1]
		}
		if strings.HasPrefix(v, "-----BEGIN ") {
			v = strings.ReplaceAll(v, `\n`, "\n")
		}
		if section { // as in ~/.aws/credentials, whose names are those of the variables in small letters
			if name = strings.ToUpper(name); name == "REGION" {
				name = "AWS_REGION"
			}
		}
		if slices.ContainsFunc(s.Items, func(i Item) bool { return i.Var == name }) {
			return fmt.Errorf("%s is there twice", name)
		}
		if v != "" {
			s.Items = append(s.Items, Item{name, v, looksSecret(name, v)})
		}
	}
	return nil
}

func looksSecret(name, v string) bool {
	if u, err := url.Parse(v); err == nil && u.Host != "" && !strings.HasPrefix(v, "-----") {
		_, password := u.User.Password()
		return password
	}
	return strings.HasPrefix(v, "-----BEGIN ") || secretName.MatchString(name) && !notSecret.MatchString(name)
}

// isLines tells NAME=VALUE lines from a key that has such a sign in it.
func isLines(text string) bool {
	n := 0
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' || line[0] == '[' {
			continue
		}
		if !lineRule.MatchString(line) {
			return false
		}
		n++
	}
	return n > 1 || n == 1 && onlyLine.MatchString(strings.TrimSpace(text))
}

// Complete tells whether the text can be all of a secret, for someone who pastes it line by line.
func Complete(text string) bool {
	text = strings.TrimSpace(text)
	switch {
	case strings.HasPrefix(text, "{"):
		return json.Valid([]byte(text))
	case strings.HasPrefix(text, "-----BEGIN "):
		return strings.HasSuffix(text, "-----") && strings.Contains(text, "-----END ")
	}
	if up := strings.ToUpper(text); isLines(text) && strings.Contains(up, "ACCESS_KEY") && !strings.Contains(up, "SECRET") {
		return false // the other half is still to come
	}
	return text != "" && !strings.HasPrefix(text, "[") || strings.Contains(text, "=")
}

// parts are the hidden ones, still without stand-ins.
func (s *Secret) parts() (all []*part) {
	for _, i := range s.Items {
		if i.Hidden {
			p := &part{Name: i.Var, Value: i.Value}
			if isPEM(i.Value) {
				p.Use = forClaims
			}
			all = append(all, p)
		}
	}
	for _, p := range pairs(all) {
		for _, x := range []*part{p.id, p.secret, p.token} {
			if x != nil {
				x.Use = forSign
			}
		}
	}
	if s.File != "" {
		var f any
		json.Unmarshal([]byte(s.File), &f)
		walk(f, "", func(name, v string) string {
			if looksSecret(name, v) && !slices.ContainsFunc(all, func(p *part) bool { return p.Value == v }) {
				p := &part{Name: name, Value: v, Use: forTokens}
				if isPEM(v) {
					p.Use = forClaims
				}
				all = append(all, p)
			}
			return v
		})
	}
	return all
}

func isPEM(v string) bool { return strings.HasPrefix(v, "-----BEGIN ") }

// walk passes on every text in a JSON file, and puts in what it gets back.
func walk(v any, name string, f func(name, v string) string) any {
	switch v := v.(type) {
	case string:
		return f(name, v)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			v[k] = walk(v[k], k, f)
		}
	case []any:
		for i := range v {
			v[i] = walk(v[i], name, f)
		}
	}
	return v
}

// pairs finds X_ACCESS_KEY_ID with X_SECRET_ACCESS_KEY, and X_SESSION_TOKEN for temporary ones.
func pairs(parts []*part) (all []pair) {
	find := func(names ...string) *part {
		for _, p := range parts {
			if slices.Contains(names, p.Name) {
				return p
			}
		}
		return nil
	}
	for _, p := range parts {
		m := pairRule.FindStringSubmatch(p.Name)
		if m == nil || strings.HasSuffix(m[1], "SECRET_") {
			continue
		}
		if s := find(m[1]+"SECRET_ACCESS_KEY", m[1]+"SECRET_KEY"); s != nil {
			all = append(all, pair{p, s, find(m[1] + "SESSION_TOKEN")})
		}
	}
	return all
}

// checkParts also makes sure that box can use the keys.
func (s *Secret) checkParts() error {
	parts := s.parts()
	if len(parts) == 0 {
		return errors.New("none of this looks secret; the names of secret parts have KEY, SECRET, TOKEN or PASSWORD in them")
	}
	for _, i := range s.Items {
		if !ValidName(i.Var) || len(i.Value) > maxLength || strings.ContainsRune(i.Value, 0) {
			return fmt.Errorf("%q: this is not a valid variable", i.Var)
		}
	}
	for _, p := range parts {
		if isPEM(p.Value) {
			if _, err := privateKey(p.Value); err != nil {
				return fmt.Errorf("%s: %w", p.Name, err)
			}
			continue
		}
		if len(p.Value) < minLength || len(p.Value) > maxLength {
			return fmt.Errorf("a secret has %d to %d characters, and %s has %d", minLength, maxLength, p.Name, len(p.Value))
		}
		if strings.ContainsFunc(p.Value, func(c rune) bool { return c < '!' || c > '~' }) {
			return fmt.Errorf("%s: a key has only letters, digits and signs, without spaces or line breaks", p.Name)
		}
	}
	if (len(s.Headers) > 0 || len(s.Query) > 0 || s.Path) && !slices.ContainsFunc(parts, func(p *part) bool { return p.Use == anywhere }) {
		return errors.New("--header, --query and --path are for keys that are sent, and this one never is")
	}
	return nil
}

func privateKey(text string) (crypto.Signer, error) {
	bad := errors.New("this is not a private key that box can use (RSA, EC or Ed25519, without a password)")
	b, _ := pem.Decode([]byte(text))
	if b == nil {
		return nil, bad
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, bad
}

// standinKey is a private key of the same kind that opens nothing. RSA takes a while to make, so this server makes one
// and keeps it: all sandboxes may know it.
func standinKey(like string) (string, error) {
	real, err := privateKey(like)
	if err != nil {
		return "", err
	}
	var k any
	file := filepath.Join(filepath.Dir(dir), "standin.pem")
	switch real := real.(type) {
	case *ecdsa.PrivateKey:
		k, err = ecdsa.GenerateKey(real.Curve, rand.Reader)
	case ed25519.PrivateKey:
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		if b, err := os.ReadFile(file); err == nil {
			return string(b), nil
		}
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		return "", err
	}
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	text := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
	if _, ok := k.(*rsa.PrivateKey); !ok {
		return string(text), nil
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".standin-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(text)
	return string(text), errors.Join(err, f.Close(), os.Rename(f.Name(), file))
}

// tokenHost is where a file says that its keys are traded for tokens.
func (s *Secret) tokenHost() (h Host, ok bool) {
	if s.File == "" {
		return h, false
	}
	var f map[string]any
	json.Unmarshal([]byte(s.File), &f)
	for _, n := range []string{"token_uri", "token_url", "token_endpoint"} {
		if v, _ := f[n].(string); v != "" {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" {
				return h, false
			}
			h = Host{strings.ToLower(u.Hostname()), 443}
			if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
				h.Port = uint16(p)
			}
			_, err = ParseHost(h.String())
			return h, err == nil
		}
	}
	if f["type"] == "authorized_user" { // Google's own tool leaves the place out
		return Host{"oauth2.googleapis.com", 443}, true
	}
	return h, false
}

// Prepare makes the stand-ins for one run. files are for the sandbox, in the folder inside; env are its variables.
func (s *Secret) Prepare(inside string) (w Swap, env []string, files map[string][]byte, err error) {
	w = Swap{Secret: *s, Parts: s.parts()}
	for _, p := range w.Parts {
		switch {
		case isPEM(p.Value):
			if p.Standin, err = standinKey(p.Value); err != nil {
				return w, nil, nil, err
			}
		case p.Use == forSign && strings.HasSuffix(p.Name, "_ID"): // some libraries want capital letters
			p.Standin = ("BOXSTANDIN" + strings.ToUpper(NewStandin(strings.Repeat("x", maxLength))[12:]))[:len(p.Value)]
		default:
			p.Standin = NewStandin(p.Value)
		}
	}
	standin := func(_, v string) string {
		for _, p := range w.Parts {
			if p.Value == v {
				return p.Standin
			}
		}
		return v
	}
	for _, i := range s.Items {
		if i.Hidden {
			i.Value = standin(i.Var, i.Value)
		}
		env = append(env, i.Var+"="+i.Value)
	}
	if s.File != "" {
		var f any
		if err = json.Unmarshal([]byte(s.File), &f); err != nil {
			return w, nil, nil, err
		}
		b, err := json.Marshal(walk(f, "", standin))
		if err != nil {
			return w, nil, nil, err
		}
		files = map[string][]byte{s.Name + ".json": b}
		env = append(env, s.Name+"="+inside+"/"+s.Name+".json")
	}
	return w, env, files, nil
}

// Defaults are variables that the libraries need and that follow from the hosts.
func (s *Secret) Defaults() []string {
	if !slices.ContainsFunc(s.Items, func(i Item) bool { return i.Var == "AWS_ACCESS_KEY_ID" }) {
		return nil
	}
	for _, h := range s.Hosts {
		if m := regionInName.FindStringSubmatch(h.Name); m != nil {
			return []string{"AWS_REGION=" + m[1], "AWS_DEFAULT_REGION=" + m[1]}
		}
	}
	return nil
}

// Kinds says in words what box found, so that people can see if it missed something.
func (s *Secret) Kinds() string {
	var hidden, shown []string
	for _, p := range s.parts() {
		hidden = append(hidden, p.Name)
	}
	for _, i := range s.Items {
		if !i.Hidden {
			shown = append(shown, i.Var)
		}
	}
	text := "Code gets stand-ins for: " + strings.Join(hidden, ", ") + "."
	if s.File != "" {
		text += " All else in the file is shown to it."
	}
	if len(shown) > 0 {
		text += " It sees as they are: " + strings.Join(shown, ", ") + "."
	}
	return text
}
