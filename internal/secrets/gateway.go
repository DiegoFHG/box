// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/drop"
	"github.com/DiegoFHG/box/internal/network"
)

// The gateway is a process of its own, one per sandbox that has secrets. The names of the secrets' hosts lead to it, and it
// answers for them with certificates that only this sandbox trusts. It swaps the stand-in for the key and passes the
// request on to the real host, over HTTPS that it checks as usual. It reads what untrusted code sends, so it has no
// rights on this server and no files. It cannot use a key for any other host, whatever it is sent.

const (
	maxConnections = 64
	maxHeader      = 64 << 10
	maxNote        = 300
)

// Config is what box tells the gateway.
type Config struct {
	Secrets []Swap
	Ports   []uint16 // of the listeners, in the order of the files
	Cert    []byte   // the authority for this sandbox
	Key     []byte
	DNS     netip.AddrPort
	Blocked []netip.Prefix
}

// Swap is a secret, and what the sandbox has in its place.
type Swap struct {
	Secret
	Parts  []*part
	tokens *tokens
}

// Note is one request, for the history.
type Note struct {
	Method string
	URL    string // without parameters
	Result string
}

// NewStandin makes something that looks like a key and means nothing. It has the same length, so that taking the
// key out of an answer does not change the length of that.
func NewStandin(value string) string {
	b := make([]byte, len(value)/2+1)
	rand.Read(b)
	text := hex.EncodeToString(b)[:len(value)]
	if len(value) >= 32 {
		text = "box-standin-" + text[12:]
	}
	return text
}

// NewAuthority makes a certificate authority for one sandbox. It can vouch only for these hosts.
func NewAuthority(names []string) (cert, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var parents []string // a name here also stands for all below it
	for _, n := range names {
		parents = append(parents, strings.TrimPrefix(n, "*."))
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "box, for this sandbox only"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomainsCritical: true, PermittedDNSDomains: parents}
	if cert, err = x509.CreateCertificate(rand.Reader, t, t, k.Public(), k); err != nil {
		return nil, nil, err
	}
	key, err = x509.MarshalPKCS8PrivateKey(k)
	return cert, key, err
}

func PEM(cert []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

type gateway struct {
	Config
	ca    *x509.Certificate
	caKey any
	proxy *httputil.ReverseProxy

	mu    sync.Mutex
	certs map[string]*tls.Certificate
	notes *json.Encoder
}

type portKey struct{}

// Serve is the gateway's process. It reads its settings from file 3, writes its notes to 4, and listens on those that
// follow. It ends when file 3 does, so also when box dies.
func Serve() error {
	os.WriteFile("/proc/self/comm", []byte("box-gateway"), 0) // only for whoever looks at the processes
	in := os.NewFile(3, "settings")
	roots, err := x509.SystemCertPool() // read now, while there still are files
	if err != nil {
		return err
	}
	g := &gateway{notes: json.NewEncoder(os.NewFile(4, "notes"))}
	d := json.NewDecoder(in)
	if err := d.Decode(&g.Config); err != nil {
		return err
	}
	for i := range g.Secrets {
		g.Secrets[i].tokens = &tokens{}
		for _, p := range g.Secrets[i].Parts {
			if p.Use == forClaims {
				k, err := privateKey(p.Standin)
				if err != nil {
					return err
				}
				p.public = k.Public()
			}
		}
	}
	if err := g.vouch(); err != nil {
		return err
	}
	var listeners []net.Listener
	for i := range g.Ports {
		f := os.NewFile(uintptr(5+i), "listener")
		l, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
	}
	if err := drop.Privileges(4*maxConnections + 32); err != nil {
		return err
	}
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) // it holds the keys
	g.proxy = &httputil.ReverseProxy{
		Rewrite:        g.rewrite,
		ModifyResponse: g.clean,
		FlushInterval:  -1,
		ErrorLog:       log.New(io.Discard, "", 0),
		ErrorHandler:   g.failed,
		Transport: &transport{RoundTripper: &http.Transport{DialContext: g.dial, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true,
			DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 1 << 20}},
	}
	slots := make(chan struct{}, maxConnections)
	for i, l := range listeners {
		s := &http.Server{Handler: g, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeader, ErrorLog: log.New(io.Discard, "", 0),
			TLSConfig: &tls.Config{GetCertificate: g.certificate, MinVersion: tls.VersionTLS12},
			BaseContext: func(net.Listener) context.Context {
				return context.WithValue(context.Background(), portKey{}, g.Ports[i])
			}}
		go s.ServeTLS(&limited{l, slots}, "", "")
	}
	io.Copy(io.Discard, io.MultiReader(d.Buffered(), in))
	return nil
}

// limited keeps one sandbox from using up everything.
type limited struct {
	net.Listener
	slots chan struct{}
}

type limitedConn struct {
	net.Conn
	done func()
}

func (l *limited) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{c, sync.OnceFunc(func() { <-l.slots })}, nil
}

func (c *limitedConn) Close() error { defer c.done(); return c.Conn.Close() }

// vouch gets ready to make certificates for the hosts.
func (g *gateway) vouch() (err error) {
	g.certs = map[string]*tls.Certificate{}
	if g.ca, err = x509.ParseCertificate(g.Cert); err != nil {
		return err
	}
	g.caKey, err = x509.ParsePKCS8PrivateKey(g.Key)
	return err
}

func (g *gateway) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(h.ServerName)
	if !hostRule.MatchString(name) || len(name) > 253 || !slices.ContainsFunc(g.Secrets, func(s Swap) bool {
		return slices.ContainsFunc(s.Reaches(), func(h Host) bool { return h.Matches(name, h.Port) })
	}) {
		return nil, errors.New("not a host of a secret")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if c := g.certs[name]; c != nil {
		return c, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "box"}, DNSNames: []string{name}, NotBefore: g.ca.NotBefore, NotAfter: g.ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	b, err := x509.CreateCertificate(rand.Reader, t, g.ca, k.Public(), g.caKey)
	if err != nil {
		return nil, err
	}
	if len(g.certs) > 1000 {
		clear(g.certs)
	}
	g.certs[name] = &tls.Certificate{Certificate: [][]byte{b}, PrivateKey: k}
	return g.certs[name], nil
}

// swaps are the secrets for one host.
func (g *gateway) swaps(h Host) (list []*Swap) {
	for i := range g.Secrets {
		if slices.ContainsFunc(g.Secrets[i].Reaches(), func(s Host) bool { return s.Matches(h.Name, h.Port) }) {
			list = append(list, &g.Secrets[i])
		}
	}
	return list
}

type targetKey struct{}

// target is one request on its way.
type target struct {
	host  Host
	swaps []*Swap
	used  []string
	hints []string

	traded, claimed bool          // so the answer may have a token
	once            []pairOfTexts // made for this request
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	port, _ := r.Context().Value(portKey{}).(uint16)
	h := Host{strings.ToLower(r.TLS.ServerName), port}
	t := &target{host: h, swaps: g.swaps(h)}
	asked, err := url.Parse("https://" + r.Host)
	refuse := func(code int, why string) {
		g.note(r, "refused: "+why)
		http.Error(w, "box: "+why, code)
	}
	switch {
	case handsOut.MatchString(h.Name):
		refuse(http.StatusForbidden, "this service hands out real keys")
	case len(t.swaps) == 0 || err != nil || !strings.EqualFold(asked.Hostname(), h.Name) || asked.Port() != "" && asked.Port() != strconv.Itoa(int(port)):
		refuse(http.StatusMisdirectedRequest, "no secret is for this host")
	case r.Method == http.MethodTrace || r.Method == http.MethodConnect:
		refuse(http.StatusMethodNotAllowed, "this method is not passed on")
	case r.Header.Get("Upgrade") != "":
		refuse(http.StatusNotImplemented, "web sockets do not work with a secret")
	default:
		g.proxy.ServeHTTP(final{w}, r.WithContext(context.WithValue(r.Context(), targetKey{}, t)))
	}
}

// final leaves out the interim answers that may come before the real one, because clean does not see them.
type final struct{ http.ResponseWriter }

func (f final) WriteHeader(code int) {
	if code >= 200 {
		f.ResponseWriter.WriteHeader(code)
	}
}

func (f final) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func targetOf(r *http.Request) *target { return r.Context().Value(targetKey{}).(*target) }

// sent tells whether a key itself may go to this host in any request, and could come back.
func (t *target) sent() bool {
	return slices.ContainsFunc(t.swaps, func(s *Swap) bool {
		h, ok := s.tokenHost()
		return ok && h == t.host || slices.ContainsFunc(s.Parts, func(p *part) bool { return p.Use == anywhere })
	})
}

func (g *gateway) rewrite(p *httputil.ProxyRequest) {
	t, out := targetOf(p.In), p.Out
	out.URL.Scheme, out.URL.Host, out.Host = "https", t.host.String(), t.host.Name
	if t.host.Port != 443 {
		out.Host = t.host.String()
	}
	out.Header.Del("Grpc-Accept-Encoding") // compressed answers could not be checked
	if t.sent() {
		for _, n := range []string{"Range", "If-Range"} { // pieces of an answer could hide a key
			out.Header.Del(n)
		}
		out.Header.Set("Accept-Encoding", "identity") // so can compression
	}
	if tokenPath.MatchString(out.URL.Path) { // the answer may have to be read
		out.Header.Set("Accept-Encoding", "identity")
	}
	for _, s := range t.swaps {
		for _, p := range s.Parts {
			h, ok := s.tokenHost()
			if atPlace := ok && h == t.host; (p.Use == anywhere || p.Use == forTokens && atPlace) && s.put(t, out, p) && !slices.Contains(t.used, s.Name) {
				t.used = append(t.used, s.Name)
			}
		}
	}
}

// put replaces the stand-in of one part wherever that is right.
func (s *Swap) put(t *target, out *http.Request, p *part) (found bool) {
	where := s.Headers
	if len(where) == 0 && len(s.Query) == 0 && !s.Path {
		where = Headers
	}
	for name, values := range out.Header {
		for i, v := range values {
			swapped := swapHeader(v, p.Standin, p.Value)
			if swapped == v {
				continue
			}
			if !slices.ContainsFunc(where, func(n string) bool { return strings.EqualFold(n, name) }) {
				t.hints = append(t.hints, "the stand-in of "+p.Name+" was in the header "+name+", where it is not replaced")
				continue
			}
			values[i], found = swapped, true
		}
	}
	if strings.Contains(out.URL.RawQuery, p.Standin) {
		parts := strings.Split(out.URL.RawQuery, "&")
		for i, x := range parts {
			name, v, _ := strings.Cut(x, "=")
			if !strings.Contains(v, p.Standin) {
				continue
			}
			if !slices.Contains(s.Query, name) {
				t.hints = append(t.hints, "the stand-in of "+p.Name+" was in the parameter "+name+", where it is not replaced")
				continue
			}
			parts[i], found = name+"="+strings.ReplaceAll(v, p.Standin, url.QueryEscape(p.Value)), true
		}
		out.URL.RawQuery = strings.Join(parts, "&")
	}
	if path := out.URL.EscapedPath(); strings.Contains(path, p.Standin) {
		if u, err := url.Parse(strings.ReplaceAll(path, p.Standin, url.PathEscape(p.Value))); s.Path && err == nil {
			out.URL.Path, out.URL.RawPath, found = u.Path, u.RawPath, true
		} else {
			t.hints = append(t.hints, "the stand-in of "+p.Name+" was in the path, where it is not replaced")
		}
	}
	return found
}

// swapHeader also looks into "Basic", which hides a name and a password in base64.
func swapHeader(v, from, to string) string {
	if kind, b, ok := strings.Cut(v, " "); ok && strings.EqualFold(kind, "basic") {
		if text, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b)); err == nil && bytes.Contains(text, []byte(from)) {
			return kind + " " + base64.StdEncoding.EncodeToString(bytes.ReplaceAll(text, []byte(from), []byte(to)))
		}
	}
	return strings.ReplaceAll(v, from, to)
}

// texts are all that must not come back.
func (t *target) texts() []pairOfTexts {
	all := slices.Clone(t.once)
	for _, s := range t.swaps {
		all = append(all, s.tokens.list()...)
		for _, p := range s.Parts {
			if p.Use != forClaims { // of another length, and never sent
				all = append(all, pairOfTexts{p.Value, p.Standin})
			}
		}
	}
	return all
}

// clean takes the keys out of an answer, in case the host repeats what it was sent.
func (g *gateway) clean(r *http.Response) error {
	t := targetOf(r.Request)
	if e := r.Header.Get("Content-Encoding"); t.sent() && e != "" && !strings.EqualFold(e, "identity") {
		return errors.New("the host sent a compressed answer, which box cannot check for the key")
	}
	if r.StatusCode == http.StatusSwitchingProtocols {
		return errors.New("the host changed the protocol")
	}
	if t.traded || t.claimed && tokenPath.MatchString(r.Request.URL.Path) {
		if r.StatusCode < 300 {
			if err := hideTokens(r, t); err != nil {
				return err
			}
		}
	}
	for _, s := range t.texts() {
		inHeaders := func(h http.Header) {
			for _, values := range h {
				for i, v := range values {
					values[i] = strings.ReplaceAll(v, s.real, s.standin)
				}
			}
		}
		inHeaders(r.Header)
		r.Body = &cleaner{from: r.Body, find: []byte(s.real), put: []byte(s.standin), end: func() { inHeaders(r.Trailer) }} // those come last
	}
	text := strconv.Itoa(r.StatusCode)
	if len(t.used) > 0 {
		text += ", with " + strings.Join(t.used, ", ")
	}
	if len(t.hints) > 0 {
		text += "; " + t.hints[0]
	}
	g.note(r.Request, text)
	return nil
}

func (g *gateway) failed(w http.ResponseWriter, r *http.Request, err error) {
	var no refusal
	if errors.As(err, &no) {
		g.note(r, "refused: "+err.Error())
		http.Error(w, "box: "+err.Error(), http.StatusForbidden)
		return
	}
	if r.Context().Err() == nil {
		g.note(r, "failed: "+err.Error())
	}
	http.Error(w, "box: the host could not be reached, or its answer could not be passed on; the user can see why in box trace", http.StatusBadGateway)
}

func (g *gateway) note(r *http.Request, result string) {
	host, path := r.TLS, r.URL.EscapedPath()
	name := ""
	if host != nil {
		name = host.ServerName
	}
	if t, ok := r.Context().Value(targetKey{}).(*target); ok {
		name = strings.TrimSuffix(t.host.String(), ":443")
	}
	for _, s := range g.Secrets { // whatever it is, no key goes into the history
		for _, p := range s.Parts {
			path, result = strings.ReplaceAll(path, url.PathEscape(p.Value), p.Standin), strings.ReplaceAll(result, p.Value, p.Standin)
		}
	}
	cut := func(s string) string { return s[:min(len(s), maxNote)] }
	g.mu.Lock()
	defer g.mu.Unlock()
	g.notes.Encode(Note{cut(r.Method), cut(name + path), cut(result)})
}

// dial finds the host the same way as for a sandbox, so never on a private network.
func (g *gateway) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	name, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	found, err := network.Lookup(name, g.DNS, g.Blocked)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", name, err)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	for _, a := range found {
		var c net.Conn
		if c, err = d.DialContext(ctx, "tcp4", net.JoinHostPort(a.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// cleaner replaces one text by another of the same length in a stream.
type cleaner struct {
	from      io.ReadCloser
	find, put []byte
	have      []byte // read, but not handed on
	safe      int    // how much of it can go
	err       error
	end       func()
}

func (c *cleaner) Read(p []byte) (int, error) {
	for c.safe == 0 {
		if c.err != nil {
			c.end()
			return 0, c.err
		}
		b := make([]byte, 32<<10)
		n, err := c.from.Read(b)
		c.have, c.err = append(c.have, b[:n]...), err
		c.have = bytes.ReplaceAll(c.have, c.find, c.put)
		c.safe = len(c.have)
		if err == nil { // the end may be the start of the text
			for n := min(len(c.have), len(c.find)-1); n > 0; n-- {
				if bytes.HasSuffix(c.have, c.find[:n]) {
					c.safe -= n
					break
				}
			}
		}
	}
	n := copy(p, c.have[:c.safe])
	c.have, c.safe = c.have[n:], c.safe-n
	return n, nil
}

func (c *cleaner) Close() error { return c.from.Close() }
