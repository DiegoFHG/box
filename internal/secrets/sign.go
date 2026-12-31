// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Amazon's services, and storage that copies them, never get the key itself: each request is signed with it (AWS
// Signature Version 4). So the code signs with a stand-in, and the gateway signs again with the real one.

const (
	maxSigned = 32 << 20 // a request that has to be read whole before it can be signed
	allSigned = 64 << 20 // all of those at the same time
	maxChunk  = 1 << 30
)

var (
	regionRule   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}[a-z0-9]$`)
	serviceRule  = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,40}[a-z0-9]$`)
	regionInName = regexp.MustCompile(`\.([a-z]{2,3}(-[a-z]+)+-[0-9]+)\.amazonaws\.com(\.cn)?$`)
	scopeRule    = regexp.MustCompile(`^AWS4-HMAC-SHA256 +Credential=([^/, ]+)/\d{8}/([^/, ]+)/([^/, ]+)/aws4_request *,`)
	hashRule     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// These hand out real keys to whoever may use them.
	handsOut = regexp.MustCompile(`^((sts|iam)[.-].*amazonaws\.com(\.cn)?|(.*[.-])?(sts|iam|iamcredentials)(\..*)?\.googleapis\.com)$`)
)

// OlderNames adds what some libraries still call the buckets of the first region.
func OlderNames(hosts []Host) (all []Host) {
	for _, h := range hosts {
		all = append(all, h)
		if n, ok := strings.CutSuffix(h.Name, "s3.us-east-1.amazonaws.com"); ok {
			all = append(all, Host{n + "s3.amazonaws.com", h.Port})
		}
	}
	return all
}

// transport puts tokens and signatures into requests just before they go out, when nothing about them changes any more.
type transport struct {
	http.RoundTripper
	reading atomic.Int64
}

// refusal is an answer that trying again does not change.
type refusal string

func (r refusal) Error() string { return string(r) }

var errTooLarge = refusal(fmt.Sprintf("box signs requests of up to %d MB for this service", maxSigned>>20))

const errNotOurs = refusal("this request does not use the stand-in in a way that box knows, so it is not passed on")

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	to := targetOf(r)
	used := func(s *Swap) {
		if !slices.Contains(to.used, s.Name) {
			to.used = append(to.used, s.Name)
		}
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-") {
		done, err := t.signAgain(r, to, used)
		if err != nil {
			return nil, err
		}
		defer done()
		return t.RoundTripper.RoundTrip(r)
	}
	if isTrade(r) {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxTrade+1))
		r.Body.Close()
		form, ferr := url.ParseQuery(string(b))
		if err != nil || ferr != nil || len(b) > maxTrade {
			return nil, refusal("this request for a token cannot be read")
		}
		for _, s := range to.swaps {
			ok, err := s.trade(form, to.host)
			if err != nil {
				return nil, err
			}
			if ok {
				used(s)
				b = []byte(form.Encode())
			}
		}
		to.traded = len(to.used) > 0
		r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	for _, s := range to.swaps {
		ok, err := s.show(to, r.Header)
		if err != nil {
			return nil, err
		}
		if ok {
			used(s)
		}
	}
	if len(to.used) == 0 && !to.sent() { // so nobody's own keys get to a host that is there for this secret only
		return nil, errNotOurs
	}
	return t.RoundTripper.RoundTrip(r)
}

func (t *transport) signAgain(r *http.Request, to *target, used func(*Swap)) (done func(), err error) {
	m := scopeRule.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil || !regionRule.MatchString(m[2]) || !serviceRule.MatchString(m[3]) || len(r.Header["Authorization"]) != 1 {
		return nil, errNotOurs
	}
	region, service := m[2], m[3]
	for _, s := range to.swaps {
		for _, p := range pairs(s.Parts) {
			if p.id.Standin != m[1] {
				continue
			}
			hash, done, err := t.payload(r)
			if err != nil {
				return nil, err
			}
			for _, n := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Date", "Date"} {
				r.Header.Del(n)
			}
			keys := aws.Credentials{AccessKeyID: p.id.Value, SecretAccessKey: p.secret.Value}
			if p.token != nil {
				keys.SessionToken = p.token.Value
			}
			err = v4.NewSigner().SignHTTP(context.Background(), keys, r, hash, service, region, time.Now(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = strings.HasPrefix(service, "s3") })
			if err != nil {
				done()
				return nil, err
			}
			used(s)
			return done, nil
		}
	}
	return nil, errNotOurs
}

// payload finds the fingerprint of the body that goes into the signature. done is for after the request.
func (t *transport) payload(r *http.Request) (hash string, done func(), err error) {
	done = func() {}
	switch h := r.Header.Get("X-Amz-Content-Sha256"); {
	case hashRule.MatchString(h), h == "UNSIGNED-PAYLOAD", h == "STREAMING-UNSIGNED-PAYLOAD-TRAILER":
		return h, done, nil // Amazon compares it with what arrives
	case h == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", h == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER":
		// Every piece is signed with the stand-in. Take the pieces apart, and send one body whose content is not signed:
		// the connection protects it, as it does with most of Amazon's libraries.
		n, err := strconv.ParseInt(r.Header.Get("X-Amz-Decoded-Content-Length"), 10, 64)
		if err != nil || n < 0 || r.Body == nil {
			return "", done, errors.New("the signed pieces of the request have no valid length")
		}
		r.Body = &pieces{closer: r.Body, from: bufio.NewReader(r.Body)}
		r.ContentLength, r.TransferEncoding = n, nil
		if n == 0 {
			r.Body.Close()
			r.Body = http.NoBody
		}
		for _, n := range []string{"X-Amz-Decoded-Content-Length", "X-Amz-Trailer", "X-Amz-Sdk-Checksum-Algorithm", "Content-Length"} {
			r.Header.Del(n)
		}
		var kept []string
		for e := range strings.SplitSeq(r.Header.Get("Content-Encoding"), ",") {
			if e = strings.TrimSpace(e); e != "" && e != "aws-chunked" {
				kept = append(kept, e)
			}
		}
		if r.Header.Del("Content-Encoding"); len(kept) > 0 {
			r.Header.Set("Content-Encoding", strings.Join(kept, ","))
		}
		r.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		return "UNSIGNED-PAYLOAD", done, nil
	case h != "":
		return "", done, refusal("this way of signing the content is not supported: " + h)
	}
	if r.Body == nil || r.Body == http.NoBody {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:]), done, nil
	}
	size := r.ContentLength
	if size < 0 {
		size = maxSigned
	}
	if size > maxSigned {
		return "", done, errTooLarge
	}
	if t.reading.Add(size) > allSigned {
		t.reading.Add(-size)
		return "", done, errors.New("too many large requests at the same time")
	}
	done = func() { t.reading.Add(-size) }
	b, err := io.ReadAll(io.LimitReader(r.Body, size+1))
	r.Body.Close()
	if err == nil && int64(len(b)) > size {
		err = errTooLarge
	}
	if err != nil {
		done()
		return "", func() {}, err
	}
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), done, nil
}

// pieces reads a body that consists of SIZE;chunk-signature=... lines, each with that many bytes after it.
type pieces struct {
	closer io.Closer
	from   *bufio.Reader
	left   int64
	ended  bool
}

func (p *pieces) line() (string, error) {
	b, err := p.from.ReadSlice('\n') // at most 4 KB
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return strings.TrimRight(string(b), "\r\n"), err
}

func (p *pieces) Read(b []byte) (int, error) {
	if p.ended {
		return 0, io.EOF
	}
	if p.left == 0 {
		l, err := p.line()
		if err != nil {
			return 0, err
		}
		size, _, _ := strings.Cut(l, ";")
		n, err := strconv.ParseInt(size, 16, 64)
		if err != nil || n < 0 || n > maxChunk {
			return 0, errors.New("the signed pieces of the request are not in order")
		}
		if p.left = n; n == 0 { // checksums may follow, and are not needed
			p.ended = true
			io.Copy(io.Discard, io.LimitReader(p.from, 64<<10))
			return 0, io.EOF
		}
	}
	n, err := p.from.Read(b[:min(int64(len(b)), p.left)])
	if p.left -= int64(n); p.left == 0 && n > 0 {
		if l, lerr := p.line(); lerr != nil || l != "" {
			return n, errors.New("the signed pieces of the request are not in order")
		}
		return n, nil
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (p *pieces) Close() error { return p.closer.Close() }
