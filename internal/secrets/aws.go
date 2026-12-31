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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Amazon's services, and storage that copies them, never get the key itself: each request is signed with it. So the code
// signs with a stand-in, and the gateway signs again with the real one. Whatever comes back cannot hold the key.

// AWS is what a secret for Amazon has besides its value, which is the secret access key.
type AWS struct {
	ID     string `json:"id"`
	Token  string `json:"token,omitempty"` // of temporary keys
	Region string `json:"region"`
}

const (
	maxSigned = 32 << 20 // a request that has to be read whole before it can be signed
	allSigned = 64 << 20 // all of those at the same time
	maxChunk  = 1 << 30
)

var (
	regionRule  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}[a-z0-9]$`)
	serviceRule = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,40}[a-z0-9]$`)
	bucketRule  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	idRule      = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	scopeRule   = regexp.MustCompile(`^AWS4-HMAC-SHA256 +Credential=([^/, ]+)/\d{8}/([^/, ]+)/([^/, ]+)/aws4_request *,`)
	hashRule    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	manyBuckets = regexp.MustCompile(`^\*\.s3[a-z0-9.-]*\.amazonaws\.com(\.cn)?$`)
	handsOut    = regexp.MustCompile(`^(sts|iam)[.-].*amazonaws\.com(\.cn)?$`) // gives real keys to whoever asks
)

// AWSHosts reads a service, s3/BUCKET or a host name.
func AWSHosts(s, region string) (hosts []Host, err error) {
	if !regionRule.MatchString(region) {
		return nil, fmt.Errorf("--aws %q: use a region, such as eu-west-1", region)
	}
	end := ".amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		end += ".cn"
	}
	service, bucket, one := strings.Cut(s, "/")
	switch {
	case strings.Contains(service, "."):
		h, err := ParseHost(s)
		return []Host{h}, err
	case !serviceRule.MatchString(service) || one && (service != "s3" || !bucketRule.MatchString(bucket)):
		return nil, fmt.Errorf("%q: use the name of a service, such as dynamodb, or s3/BUCKET, or a full host name", s)
	case service != "s3":
		return []Host{{service + "." + region + end, 443}}, nil
	}
	places := []string{"s3." + region + end}
	if region == "us-east-1" {
		places = append(places, "s3"+end) // the older name, which some libraries still use
	}
	for _, p := range places {
		if one {
			hosts = append(hosts, Host{bucket + "." + p, 443})
		} else {
			hosts = append(hosts, Host{p, 443}, Host{"*." + p, 443})
		}
	}
	return hosts, nil
}

func (s *Secret) checkAWS() error {
	if len(s.Headers) > 0 || len(s.Query) > 0 || s.Path {
		return errors.New("--header, --query and --path are not for --aws: these keys are never sent")
	}
	if !idRule.MatchString(s.AWS.ID) {
		return errors.New("the access key ID is missing or wrong")
	}
	if !regionRule.MatchString(s.AWS.Region) {
		return fmt.Errorf("--aws %q: use a region, such as eu-west-1", s.AWS.Region)
	}
	if len(s.AWS.Token) > maxLength || strings.ContainsFunc(s.AWS.Token, func(c rune) bool { return c < '!' || c > '~' }) {
		return errors.New("the session token has characters that do not belong there")
	}
	for _, h := range s.Hosts {
		if handsOut.MatchString(h.Name) {
			return fmt.Errorf("%s: this service hands out real keys, so code could get one there", h.Name)
		}
	}
	return nil
}

// AWSKeys reads keys the way Amazon's tools write them: NAME=VALUE lines, also with export, or with spaces as in ~/.aws/credentials.
func (s *Secret) AWSKeys(text string) error {
	places := map[string]*string{"aws_access_key_id": &s.AWS.ID, "aws_secret_access_key": &s.Value, "aws_session_token": &s.AWS.Token}
	for line := range strings.Lines(text) {
		name, v, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "=")
		p := places[strings.ToLower(strings.TrimSpace(name))]
		if p == nil {
			continue
		}
		if *p != "" {
			return fmt.Errorf("%s is there twice; give the keys of one account only", strings.TrimSpace(name))
		}
		*p = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	if s.AWS.ID == "" || s.Value == "" {
		return errors.New("two lines are needed: AWS_ACCESS_KEY_ID=... and AWS_SECRET_ACCESS_KEY=..., and AWS_SESSION_TOKEN=... for temporary keys")
	}
	return nil
}

func newStandinID(id string) string {
	return ("BOXSTANDIN" + strings.ToUpper(NewStandin(strings.Repeat("x", 128))[12:]))[:len(id)]
}

// transport signs requests for Amazon just before they go out, when nothing about them changes any more.
type transport struct {
	http.RoundTripper
	reading atomic.Int64
}

// refusal is an answer that trying again does not change.
type refusal string

func (r refusal) Error() string { return string(r) }

var errTooLarge = refusal(fmt.Sprintf("box signs requests of up to %d MB for this service", maxSigned>>20))

const errNotOurs = refusal("only requests signed with the stand-in are passed on, in the usual way (AWS4-HMAC-SHA256, in the header)")

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	where := targetOf(r)
	i := slices.IndexFunc(where.swaps, func(s *Swap) bool { return s.AWS != nil })
	if i < 0 {
		return t.RoundTripper.RoundTrip(r)
	}
	s := where.swaps[i]
	m := scopeRule.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil || m[1] != s.StandinID || !regionRule.MatchString(m[2]) || !serviceRule.MatchString(m[3]) || len(r.Header["Authorization"]) != 1 {
		return nil, errNotOurs
	}
	region, service := m[2], m[3]
	hash, done, err := t.payload(r)
	if err != nil {
		return nil, err
	}
	defer done()
	for _, n := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Date", "Date"} {
		r.Header.Del(n)
	}
	err = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: s.AWS.ID, SecretAccessKey: s.Value, SessionToken: s.AWS.Token}, r, hash, service, region, time.Now(),
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = strings.HasPrefix(service, "s3") })
	if err != nil {
		return nil, err
	}
	where.used = append(where.used, s.Name)
	return t.RoundTripper.RoundTrip(r)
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
