// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package network

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	dm "golang.org/x/net/dns/dnsmessage"
)

// Addresses that no sandbox may reach, unless listed one by one with --allow-net.
var privateNets = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")

// Names that belong to private networks. They are answered here and never sent out.
var privateNames = []string{"internal", "local", "localhost", "lan", "corp", "home", "intranet", "private", "home.arpa", "arpa"}

const (
	queriesPerSecond   = 50
	nameBytesPerMinute = 2000 // distinct names only; slows smuggling data out through lookups
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// resolver answers name lookups for exactly one sandbox.
type resolver struct {
	client   netip.Addr
	upstream netip.AddrPort
	blocked  []netip.Prefix
	list     map[string][]uint16                                      // nil in internet mode
	open     func(a netip.Addr, port uint16, ttl time.Duration) error // list mode: lets an address through
	log      func(name, result string)
	member   func(name string) (netip.Addr, bool) // sandboxes on a joined network
	offline  bool                                 // members only
	gateway  map[string]bool                      // hosts that box asks itself, to add a secret
	host     netip.Addr                           // where it does that

	mu          sync.Mutex
	sec, minute int64
	queries     int
	bytes       int
	seen        map[string]bool

	udp net.PacketConn
	tcp net.Listener
}

func (r *resolver) start(addr netip.AddrPort) error {
	var err error
	if r.udp, err = net.ListenPacket("udp4", addr.String()); err != nil {
		return err
	}
	if r.tcp, err = net.Listen("tcp4", addr.String()); err != nil {
		r.udp.Close()
		return err
	}
	go r.serveUDP()
	go r.serveTCP()
	return nil
}

func (r *resolver) close() {
	r.udp.Close()
	r.tcp.Close()
}

func (r *resolver) serveUDP() {
	slots := make(chan struct{}, 64)
	for {
		buf := make([]byte, 1500)
		n, from, err := r.udp.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil || !r.known(from) {
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				if out := r.answer(buf[:n], 512); out != nil {
					r.udp.WriteTo(out, from)
				}
			}()
		default: // too busy: drop, the client retries
		}
	}
}

func (r *resolver) serveTCP() {
	slots := make(chan struct{}, 16)
	for {
		c, err := r.tcp.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { c.Close(); <-slots }()
				if !r.known(c.RemoteAddr()) {
					return
				}
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if q, err := readTCP(c); err == nil {
					if out := r.answer(q, 65535); out != nil {
						c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
					}
				}
			}()
		default:
			c.Close()
		}
	}
}

func readTCP(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func (r *resolver) known(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	return err == nil && ap.Addr().Unmap() == r.client
}

// toGateway also knows names like *.example.com, which stand for all below them.
func (r *resolver) toGateway(name string) bool {
	if r.gateway[name] {
		return true
	}
	for rest := name; len(r.gateway) > 0; {
		_, after, more := strings.Cut(rest, ".")
		if !more {
			break
		}
		if r.gateway["*."+after] {
			return true
		}
		rest = after
	}
	return false
}

func (r *resolver) limited(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().Unix()
	if r.sec != now {
		r.sec, r.queries = now, 0
	}
	if r.minute != now/60 {
		r.minute, r.bytes, r.seen = now/60, 0, map[string]bool{}
	}
	if r.queries++; r.queries > queriesPerSecond {
		return true
	}
	if !r.seen[name] {
		if r.bytes+len(name) > nameBytesPerMinute {
			return true
		}
		r.bytes += len(name)
		r.seen[name] = true
	}
	return false
}

func (r *resolver) isBlocked(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range r.blocked {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isPrivateName(name string) bool {
	if !strings.Contains(name, ".") {
		return true
	}
	for _, s := range privateNames {
		if strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// answer handles one query. The packet comes from untrusted code; nil means no reply.
func (r *resolver) answer(pkt []byte, max int) []byte {
	var p dm.Parser
	h, err := p.Start(pkt)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	if _, err := p.Question(); err != dm.ErrSectionDone {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	res := dm.Message{
		Header:    dm.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true},
		Questions: []dm.Question{q},
	}
	reply := func(code dm.RCode, result string) []byte {
		r.log(name, result)
		res.RCode = code
		if code != dm.RCodeSuccess {
			res.Answers = nil
		}
		b, err := res.Pack()
		if err != nil {
			return nil
		}
		if len(b) > max { // ask the client to retry over TCP
			res.Answers, res.Truncated = nil, true
			b, _ = res.Pack()
		}
		return b
	}

	ports, listed := r.list[name]
	var ip netip.Addr
	isMember := false
	if r.member != nil {
		ip, isMember = r.member(name)
	}
	switch {
	case r.toGateway(name) && q.Type == dm.TypeA: // does not count for the limit: nobody else is asked
		res.Answers = []dm.Resource{{Header: dm.ResourceHeader{Name: q.Name, Class: dm.ClassINET, TTL: 60}, Body: &dm.AResource{A: r.host.As4()}}}
		return reply(dm.RCodeSuccess, "through box, which adds the secret")
	case r.toGateway(name) && q.Type == dm.TypeAAAA:
		return reply(dm.RCodeSuccess, "no IPv6")
	case r.limited(name):
		return reply(dm.RCodeRefused, "refused: too many lookups")
	case isMember:
		if q.Type == dm.TypeAAAA {
			return reply(dm.RCodeSuccess, "no IPv6")
		}
		if q.Type != dm.TypeA {
			return reply(dm.RCodeRefused, "refused: record type")
		}
		res.Answers = []dm.Resource{{Header: dm.ResourceHeader{Name: q.Name, Class: dm.ClassINET, TTL: 1}, Body: &dm.AResource{A: ip.As4()}}}
		return reply(dm.RCodeSuccess, "joined sandbox at "+ip.String())
	case r.offline:
		return reply(dm.RCodeNameError, "refused: network is off")
	case r.list != nil && !listed:
		return reply(dm.RCodeRefused, "refused: not on the list")
	case isPrivateName(name):
		return reply(dm.RCodeNameError, "refused: private name")
	case q.Type == dm.TypeAAAA:
		return reply(dm.RCodeSuccess, "no IPv6")
	case q.Type != dm.TypeA:
		return reply(dm.RCodeRefused, "refused: record type")
	}

	up, err := r.ask(q)
	if err != nil {
		return reply(dm.RCodeServerFailure, "no answer from the public resolver")
	}
	if up.RCode != dm.RCodeSuccess {
		return reply(up.RCode, "not found")
	}
	// Only addresses go back, under the name that was asked. Aliases are not shown.
	for _, a := range up.Answers {
		v, ok := a.Body.(*dm.AResource)
		if !ok {
			continue
		}
		if r.isBlocked(netip.AddrFrom4(v.A)) {
			return reply(dm.RCodeNameError, "refused: points to a blocked address")
		}
		a.Header.TTL = min(a.Header.TTL, 300)
		res.Answers = append(res.Answers, dm.Resource{
			Header: dm.ResourceHeader{Name: q.Name, Class: dm.ClassINET, TTL: a.Header.TTL}, Body: v})
	}
	for _, a := range res.Answers {
		ttl := time.Duration(a.Header.TTL) * time.Second
		for _, port := range ports {
			if err := r.open(netip.AddrFrom4(a.Body.(*dm.AResource).A), port, ttl); err != nil {
				return reply(dm.RCodeServerFailure, "firewall: "+err.Error())
			}
		}
	}
	return reply(dm.RCodeSuccess, "ok")
}

// Blocked are the addresses that no sandbox may reach, and these too.
func Blocked(more []netip.Prefix) []netip.Prefix {
	return append(append([]netip.Prefix{}, privateNets...), more...)
}

// Lookup finds a name for box itself, by the same rules as for a sandbox.
func Lookup(name string, upstream netip.AddrPort, blocked []netip.Prefix) (found []netip.Addr, err error) {
	r := &resolver{upstream: upstream, blocked: blocked}
	n, err := dm.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	if isPrivateName(name) {
		return nil, errors.New("this is a private name")
	}
	up, err := r.ask(dm.Question{Name: n, Type: dm.TypeA, Class: dm.ClassINET})
	if err != nil {
		return nil, err
	}
	for _, a := range up.Answers {
		if v, ok := a.Body.(*dm.AResource); ok {
			if r.isBlocked(netip.AddrFrom4(v.A)) {
				return nil, errors.New("it points to a blocked address")
			}
			found = append(found, netip.AddrFrom4(v.A))
		}
	}
	if len(found) == 0 {
		return nil, errors.New("not found")
	}
	return found, nil
}

func (r *resolver) ask(q dm.Question) (*dm.Message, error) {
	m := dm.Message{Header: dm.Header{ID: uint16(rand.Uint32()), RecursionDesired: true}, Questions: []dm.Question{q}}
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	for _, network := range []string{"udp", "tcp"} {
		var c net.Conn
		if c, err = net.DialTimeout(network, r.upstream.String(), 2*time.Second); err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var in []byte
		if network == "udp" {
			buf := make([]byte, 4096)
			var n int
			if _, err = c.Write(b); err == nil {
				n, err = c.Read(buf)
			}
			in = buf[:n]
		} else if _, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err == nil {
			in, err = readTCP(c)
		}
		c.Close()
		if err != nil {
			return nil, err
		}
		var a dm.Message
		if err = a.Unpack(in); err != nil {
			return nil, err
		}
		if a.ID != m.ID || !a.Response || len(a.Questions) != 1 || a.Questions[0].Type != q.Type ||
			!strings.EqualFold(a.Questions[0].Name.String(), q.Name.String()) {
			return nil, errors.New("answer does not match the question")
		}
		if !a.Truncated {
			return &a, nil
		}
	}
	return nil, errors.New("answer too long")
}
