// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package secrets

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Many services do not take a key itself. A program trades it for a token that lasts an hour or so, nearly always in the
// way of OAuth 2, and what it shows may be signed with a private key (JWT). The gateway puts the real key into the trade,
// and keeps the token: the code gets a stand-in for that too.

const (
	maxTrade  = 64 << 10
	maxAnswer = 1 << 20
	maxTokens = 50
)

var (
	tokenPath = regexp.MustCompile(`(?i)(token|oauth)`)
	keyFields = []string{"client_secret", "refresh_token", "subject_token"} // where a trade has a key
	jwtFields = []string{"assertion", "client_assertion"}
	gotFields = []string{"access_token", "refresh_token", "id_token", "token", "accessToken", "refreshToken", "idToken"}
)

// tokens are those that code has got in one run, with their stand-ins.
type tokens struct {
	mu  sync.Mutex
	all []pairOfTexts
}

type pairOfTexts struct{ real, standin string }

func (t *tokens) list() []pairOfTexts {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.all)
}

// real finds the token behind a stand-in.
func (t *tokens) real(standin string) string {
	for _, p := range t.list() {
		if p.standin == standin {
			return p.real
		}
	}
	return ""
}

func (t *tokens) keep(real string) (standin string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.all {
		if p.real == real {
			return p.standin
		}
	}
	standin = NewStandin(real)
	if head, sig := cutLast(real); strings.Count(real, ".") == 2 && strings.HasPrefix(real, "eyJ") {
		standin = head + "." + NewStandin(sig) // programs may read what such a token says; without the end it is worth nothing
	}
	if len(t.all) >= maxTokens {
		t.all = t.all[1:]
	}
	t.all = append(t.all, pairOfTexts{real, standin})
	return standin
}

func cutLast(s string) (head, end string) {
	i := strings.LastIndexByte(s, '.')
	return s[:max(i, 0)], s[i+1:]
}

// isTrade recognizes a request for a token.
func isTrade(r *http.Request) bool {
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return r.Method == http.MethodPost && kind == "application/x-www-form-urlencoded" && tokenPath.MatchString(r.URL.Path) && r.Body != nil
}

// trade puts the real keys into a request for a token. It says no if none of them is used in it.
func (w *Swap) trade(form url.Values, h Host) (used bool, err error) {
	place, named := w.tokenHost()
	for _, n := range keyFields {
		for i, v := range form[n] {
			if real := w.tokens.real(v); real != "" {
				form[n][i], used = real, true
				continue
			}
			for _, p := range w.Parts {
				if p.Standin == v && (p.Use == anywhere || p.Use == forTokens && named && place == h) {
					form[n][i], used = p.Value, true
				}
			}
		}
	}
	for _, n := range jwtFields {
		for i, v := range form[n] {
			signed, err := w.claim(v)
			if err != nil {
				return used, err
			}
			if signed != "" {
				form[n][i], used = signed, true
			}
		}
	}
	return used, nil
}

var hashes = map[string]crypto.Hash{"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512, "ES256": crypto.SHA256, "ES384": crypto.SHA384, "EdDSA": 0}

// claim signs a JWT again with the real key, if it was signed with a stand-in of this secret. The text is empty if not.
func (w *Swap) claim(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !slices.ContainsFunc(w.Parts, func(p *part) bool { return p.Use == forClaims }) {
		return "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	sig, serr := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	head := map[string]any{}
	if err != nil || serr != nil || json.Unmarshal(b, &head) != nil {
		return "", nil
	}
	alg, _ := head["alg"].(string)
	hash, known := hashes[alg]
	if !known {
		return "", refusal("tokens signed with " + strconv.Quote(alg) + " are not supported")
	}
	sum := func(text string) []byte {
		if hash == 0 {
			return []byte(text)
		}
		h := hash.New()
		io.WriteString(h, text)
		return h.Sum(nil)
	}
	for _, p := range w.Parts {
		if p.Use != forClaims || !verify(p.public, hash, sum(parts[0]+"."+parts[1]), sig) {
			continue
		}
		for _, x := range w.Parts { // the name of the key, which the file has too
			if head["kid"] == x.Standin && x.Use == forTokens {
				head["kid"] = x.Value
			}
		}
		b, err := json.Marshal(head)
		if err != nil {
			return "", err
		}
		text := base64.RawURLEncoding.EncodeToString(b) + "." + parts[1]
		key, err := privateKey(p.Value)
		if err != nil {
			return "", err
		}
		if sig, err = sign(key, hash, sum(text)); err != nil {
			return "", err
		}
		return text + "." + base64.RawURLEncoding.EncodeToString(sig), nil
	}
	return "", nil
}

func verify(k crypto.PublicKey, hash crypto.Hash, sum, sig []byte) bool {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return hash != 0 && rsa.VerifyPKCS1v15(k, hash, sum, sig) == nil
	case *ecdsa.PublicKey:
		n := len(sig) / 2
		return hash != 0 && n > 0 && ecdsa.Verify(k, sum, new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:]))
	case ed25519.PublicKey:
		return hash == 0 && ed25519.Verify(k, sum, sig)
	}
	return false
}

func sign(k crypto.Signer, hash crypto.Hash, sum []byte) ([]byte, error) {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		if hash != 0 {
			return rsa.SignPKCS1v15(rand.Reader, k, hash, sum)
		}
	case *ecdsa.PrivateKey:
		if hash != 0 {
			r, s, err := ecdsa.Sign(rand.Reader, k, sum)
			if err != nil {
				return nil, err
			}
			n := (k.Curve.Params().BitSize + 7) / 8
			b := make([]byte, 2*n)
			r.FillBytes(b[:n])
			s.FillBytes(b[n:])
			return b, nil
		}
	case ed25519.PrivateKey:
		if hash == 0 {
			return ed25519.Sign(k, sum), nil
		}
	}
	return nil, errors.New("the key does not fit this kind of token")
}

// show replaces tokens and signed claims in the headers.
func (w *Swap) show(t *target, h http.Header) (used bool, err error) {
	for _, n := range Headers {
		for i, v := range h[n] {
			kind, token, two := strings.Cut(v, " ")
			if !two {
				kind, token = "", v
			}
			for _, p := range w.tokens.list() {
				v = swapHeader(v, p.standin, p.real)
			}
			if v != h[n][i] {
				h[n][i], used = v, true
				continue
			}
			real := ""
			if strings.Count(token, ".") == 2 {
				if real, err = w.claim(token); err != nil {
					return used, err
				}
				if real != "" {
					t.claimed = true
					t.once = append(t.once, pairOfTexts{real, NewStandin(real)})
				}
			}
			if real != "" {
				h[n][i], used = strings.TrimPrefix(kind+" "+real, " "), true
			}
		}
	}
	return used, nil
}

// hideTokens keeps the tokens of an answer, and leaves stand-ins in it.
func hideTokens(r *http.Response, t *target) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxAnswer+1))
	r.Body.Close()
	if err != nil {
		return err
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if len(b) > maxAnswer || d.Decode(&v) != nil {
		return errors.New("the answer should have a token, but box cannot read it")
	}
	keep := t.swaps[0].tokens
	for _, s := range t.swaps {
		if slices.Contains(t.used, s.Name) {
			keep = s.tokens
		}
	}
	v = walk(v, "", func(name, text string) string {
		if slices.Contains(gotFields, name) && len(text) >= minLength {
			return keep.keep(text)
		}
		return text
	})
	if b, err = json.Marshal(v); err != nil {
		return err
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	r.Header.Set("Content-Length", strconv.Itoa(len(b)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil
	return nil
}
