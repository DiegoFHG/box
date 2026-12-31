// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package network gives a sandbox its own link, firewall, name lookups and shared networks.
package network

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/state"
)

// Each sandbox gets its own link to the host, with its own firewall chains, so
// sandboxes share no network with each other.
const poolPrefix = "10.231" // each run takes a /30 from 10.231.0.0/16

type Network struct {
	id       string
	link     string
	Host, IP netip.Addr
	DNS      *resolver
	Gateway  []*os.File        // where the secrets' gateway listens, one for each port
	moved    map[uint16]uint16 // from those ports to the ones that the sandbox uses
	stop     chan struct{}
	reports  *ruleReports // nil if Linux does not report changes here
	fixed    int          // how many rules must stay in place

	mu     sync.Mutex
	opened map[netip.AddrPort]time.Time
}

func NamespaceName(id string) string { return "box-" + id }

func linkName(id string) string { return "bx" + id }

func chainOut(id string) string { return "BOX-" + id } // sandbox to the outside

func chainList(id string) string { return "BOX-L-" + id } // destinations allowed by name

func chainAllow(id string) string { return "BOX-A-" + id } // record, then accept

func chainDrop(id string) string { return "BOX-D-" + id } // record, then drop

func chainPeers(id string) string { return "BOX-N-" + id } // members this sandbox may call

func chainCallers(id string) string { return "BOX-C-" + id } // members that may call this sandbox

func chainIn(id string) string { return "BOX-I-" + id } // sandbox to this server

// recorded marks connections whose first packet is already in the history.
const recorded = "0xb0c5"

// iptablesRestore changes each table in one step, which is much faster than one command per rule.
func iptablesRestore(tables map[string][]string) error {
	var in strings.Builder
	for t, lines := range tables {
		if len(lines) > 0 {
			fmt.Fprintf(&in, "*%s\n%s\nCOMMIT\n", t, strings.Join(lines, "\n"))
		}
	}
	if in.Len() == 0 {
		return nil
	}
	cmd := exec.Command("iptables-restore", "-w", "10", "--noflush")
	cmd.Stdin = strings.NewReader(in.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("iptables-restore: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func Iptables(args ...string) error {
	out, err := exec.Command("iptables", append([]string{"-w", "10"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// Setup builds the link and its firewall. Rules go in before the link comes up.
func Setup(id string, o *options.Options, log func(name, result string)) (n *Network, err error) {
	n = &Network{id: id, link: linkName(id), stop: make(chan struct{}), opened: map[netip.AddrPort]time.Time{}}
	defer func() {
		if err != nil {
			if n.DNS != nil {
				n.DNS.close()
			}
			n.CloseGateway()
			n.stopReports()
			Teardown(id)
		}
	}()
	if os.Getenv("BOX_POLL_RULES") == "" { // set by the tests, to try the other way
		n.reports, _ = openRuleReports()
	}
	// One at a time, so that addresses stay unique and members of a network see each other.
	unlock, err := state.Lock("network.lock")
	if err != nil {
		return n, err
	}
	locked := true
	release := func() {
		if locked {
			locked = false
			unlock()
		}
	}
	defer release() // runs before the cleanup above, which takes the lock itself
	if err = n.pickAddresses(o.Name); err != nil {
		return n, err
	}
	if err = n.listenForGateway(o.GatewayPorts); err != nil {
		return n, fmt.Errorf("gateway: %w", err)
	}
	if err = n.firewall(o); err != nil {
		return n, err
	}
	if n.reports != nil && !n.reports.work(chainOut(id)) {
		n.stopReports()
		n.reports = nil
	}
	if err = n.connect(); err != nil {
		return n, fmt.Errorf("network link: %w", err)
	}
	release()
	if err = enableForwarding(); err != nil {
		return n, err
	}

	if o.Net == "off" && len(o.Join) == 0 { // published ports only: nothing to look up, nowhere to go
		return n, nil
	}
	r := &resolver{client: n.IP, upstream: o.DNS, log: log, open: n.openAddress}
	r.offline = o.Net == "off"
	r.gateway, r.host = o.GatewayNames, n.Host
	if len(o.Join) > 0 {
		r.member = func(name string) (netip.Addr, bool) { return findMember(id, o.Join, name) }
	}
	r.blocked = append(append(r.blocked, privateNets...), o.BlockNet...)
	if o.Net == "list" {
		r.list = map[string][]uint16{}
		for _, d := range o.Allow {
			if d.Name != "" {
				r.list[d.Name] = append(r.list[d.Name], d.Port)
			}
		}
	}
	if err = r.start(netip.AddrPortFrom(n.Host, 53)); err != nil {
		return n, fmt.Errorf("resolver: %w", err)
	}
	n.DNS = r
	go n.expire()
	return n, nil
}

// pickAddresses gives a named run the same address each time if it can, for programs that look a name up only once.
func (n *Network) pickAddresses(name string) error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	for try := range 200 {
		x, y := rand.IntN(256), rand.IntN(64)*4
		if try == 0 && name != "" {
			h := fnv.New32a()
			h.Write([]byte(strings.ToLower(name)))
			x, y = int(h.Sum32()>>8&255), int(h.Sum32()&63)*4
		}
		host := netip.MustParseAddr(fmt.Sprintf("%s.%d.%d", poolPrefix, x, y+1))
		used := false
		for _, r := range routes {
			if r.Dst != nil && r.Dst.IP != nil && !r.Dst.IP.IsUnspecified() && r.Dst.Contains(host.AsSlice()) {
				used = true
			}
		}
		if !used {
			n.Host, n.IP = host, host.Next()
			return nil
		}
	}
	return fmt.Errorf("no free addresses in %s.0.0/16; does this server already use that range?", poolPrefix)
}

// LogGroup is this run's own NFLOG group. Its address block is unique on this server, so the group is too.
func (n *Network) LogGroup() uint16 {
	a := n.Host.As4()
	return 0x4000 | uint16(a[2])<<6 | uint16(a[3])>>2
}

func (n *Network) firewall(o *options.Options) error {
	out, in, list, ip := chainOut(n.id), chainIn(n.id), chainList(n.id), n.IP.String()
	allow, drop, group := chainAllow(n.id), chainDrop(n.id), strconv.Itoa(int(n.LogGroup()))
	tables := map[string][]string{}
	rules := [][]string{
		{"-A", allow, "-j", "NFLOG", "--nflog-group", group, "--nflog-prefix", "allowed"},
		{"-A", allow, "-j", "CONNMARK", "--set-mark", recorded},
		{"-A", allow, "-j", "ACCEPT"},
		{"-A", drop, "-j", "NFLOG", "--nflog-group", group, "--nflog-prefix", "blocked"},
		{"-A", drop, "-j", "DROP"},
		{"-A", out, "!", "-s", ip, "-j", drop},
		{"-A", out, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		// Later packets of an allowed flow that nobody has answered yet: record only the first.
		{"-A", out, "-m", "connmark", "--mark", recorded, "-j", "ACCEPT"},
	}
	rules = append(rules, []string{"-A", out, "-j", chainPeers(n.id)})
	// Addresses the user listed one by one, which may be private. Metadata never is.
	for _, d := range o.Allow {
		if d.Addr.IsValid() {
			rules = append(rules, []string{"-A", out, "-d", d.Addr.String(), "-p", "tcp", "--dport", strconv.Itoa(int(d.Port)), "-j", allow})
		}
	}
	for _, p := range append(append([]netip.Prefix{}, privateNets...), o.BlockNet...) {
		rules = append(rules, []string{"-A", out, "-d", p.String(), "-j", drop})
	}
	for _, proto := range []string{"udp", "tcp"} { // use our resolver, not another one
		rules = append(rules, []string{"-A", out, "-p", proto, "-m", "multiport", "--dports", "53,853", "-j", drop})
	}
	rules = append(rules, []string{"-A", out, "-j", list})
	if o.Net == "internet" {
		rules = append(rules, []string{"-A", out, "-j", allow})
	} else {
		rules = append(rules, []string{"-A", out, "-j", drop})
	}
	// The sandbox may talk to this server only to answer on its published ports and for name lookups.
	for _, p := range o.Ports {
		rules = append(rules, []string{"-A", in, "-s", ip, "-d", n.Host.String(), "-p", "tcp", "--sport", strconv.Itoa(int(p.Inside)),
			"-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"})
	}
	for _, proto := range []string{"udp", "tcp"} {
		if o.Net == "off" && len(o.Join) == 0 {
			break
		}
		rules = append(rules, []string{"-A", in, "-s", ip, "-d", n.Host.String(), "-p", proto, "--dport", "53", "-j", "ACCEPT"})
	}
	for _, real := range slices.Sorted(maps.Keys(n.moved)) {
		to := []string{"-A", in, "-s", ip, "-d", n.Host.String(), "-p", "tcp", "--dport", strconv.Itoa(int(real))}
		rules = append(rules, append(slices.Clone(to), "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"), append(to, "-j", allow))
		tables["nat"] = append(tables["nat"], strings.Join([]string{"-I PREROUTING 1 -i", n.link, "-s", ip, "-d", n.Host.String(), "-p tcp --dport", strconv.Itoa(int(n.moved[real])),
			"-m comment --comment", "box-" + n.id, "-j REDIRECT --to-ports", strconv.Itoa(int(real))}, " "))
	}
	rules = append(rules, []string{"-A", in, "-j", drop})
	n.fixed = len(rules)
	for _, c := range []string{out, in, list, allow, drop, chainPeers(n.id), chainCallers(n.id)} {
		tables["filter"] = append(tables["filter"], ":"+c+" - [0:0]")
	}
	for _, r := range rules {
		tables["filter"] = append(tables["filter"], strings.Join(r, " "))
	}
	if len(o.Join) > 0 {
		me := member{ID: n.id, Name: o.Name, IP: n.IP, Networks: o.Join}
		others, err := members()
		if err != nil {
			return err
		}
		for _, m := range others {
			if me.shares(m.Networks) {
				tables["filter"] = append(append(tables["filter"], openTo(me, m)...), openTo(m, me)...)
			}
		}
		if err := me.save(); err != nil {
			return err
		}
	}
	for _, h := range hooks(n.id, ip) {
		if h.table == "filter" {
			n.fixed++
		}
		tables[h.table] = append(tables[h.table], "-I "+h.chain+" 1 "+strings.Join(h.rule, " "))
	}
	return iptablesRestore(tables)
}

type hook struct {
	table, chain string
	rule         []string
}

// hooks are the rules placed in shared chains. Each is inserted first, so the last one here wins.
func hooks(id, ip string) []hook {
	l := linkName(id)
	return []hook{
		{"filter", "INPUT", []string{"-i", l, "-j", chainIn(id)}},
		{"filter", "FORWARD", []string{"-o", l, "-j", "DROP"}},
		{"filter", "FORWARD", []string{"-o", l, "-j", chainCallers(id)}},
		{"filter", "FORWARD", []string{"-o", l, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}},
		{"filter", "FORWARD", []string{"-i", l, "-j", chainOut(id)}},
		{"nat", "POSTROUTING", []string{"-s", ip, "!", "-o", l, "-m", "comment", "--comment", "box-" + id, "-j", "MASQUERADE"}},
	}
}

// NewNamespace gives a sandbox its own network with only the loopback address.
func NewNamespace(id string) error {
	runtime.LockOSThread() // namespaces belong to a thread
	origin, err := netns.Get()
	if err != nil {
		return err
	}
	defer origin.Close()
	ns, err := netns.NewNamed(NamespaceName(id))
	if err != nil {
		return err // the thread stays locked, so it is thrown away
	}
	defer ns.Close()
	if err := netns.Set(origin); err != nil {
		return err
	}
	runtime.UnlockOSThread()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		return err
	}
	return h.LinkSetUp(lo)
}

func (n *Network) connect() error {
	ns, err := netns.GetFromName(NamespaceName(n.id))
	if err != nil {
		return err
	}
	defer ns.Close()
	peer := "bp" + n.id
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: n.link}, PeerName: peer, PeerNamespace: netlink.NsFd(int(ns))}
	if err := netlink.LinkAdd(veth); err != nil {
		return err
	}
	link, err := netlink.LinkByName(n.link)
	if err != nil {
		return err
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil { // no IPv6 until it has the same rules
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+n.link+"/disable_ipv6", []byte("1"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	mask := net.CIDRMask(30, 32)
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: n.Host.AsSlice(), Mask: mask}}); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}

	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	inside, err := h.LinkByName(peer)
	if err != nil {
		return err
	}
	if err := h.LinkSetName(inside, "eth0"); err != nil {
		return err
	}
	if err := h.AddrAdd(inside, &netlink.Addr{IPNet: &net.IPNet{IP: n.IP.AsSlice(), Mask: mask}}); err != nil {
		return err
	}
	if err := h.LinkSetUp(inside); err != nil {
		return err
	}
	return h.RouteAdd(&netlink.Route{LinkIndex: inside.Attrs().Index, Gw: n.Host.AsSlice()})
}

func enableForwarding() error {
	const path = "/proc/sys/net/ipv4/ip_forward"
	b, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(b)) == "1" {
		return err
	}
	fmt.Fprintln(os.Stderr, "box: turning on IPv4 forwarding on this server, which sandbox networking needs")
	return os.WriteFile(path, []byte("1"), 0)
}

// openAddress lets a resolved address through in list mode, for a little longer than the answer is valid.
func (n *Network) openAddress(a netip.Addr, port uint16, ttl time.Duration) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := netip.AddrPortFrom(a, port)
	if _, ok := n.opened[key]; !ok {
		if err := Iptables(append([]string{"-A", chainList(n.id)}, n.listRule(key)...)...); err != nil {
			return err
		}
	}
	n.opened[key] = time.Now().Add(max(ttl, time.Minute) + time.Minute)
	return nil
}

func (n *Network) listRule(k netip.AddrPort) []string {
	return []string{"-d", k.Addr().String(), "-p", "tcp", "--dport", strconv.Itoa(int(k.Port())), "-j", chainAllow(n.id)}
}

func (n *Network) expire() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case now := <-t.C:
			n.mu.Lock()
			for k, until := range n.opened {
				if now.After(until) && Iptables(append([]string{"-D", chainList(n.id)}, n.listRule(k)...)...) == nil {
					delete(n.opened, k)
				}
			}
			n.mu.Unlock()
		}
	}
}

// listenForGateway takes any free ports, because this server may use the usual ones itself. The firewall leads the
// sandbox there. The address does not exist yet.
func (n *Network) listenForGateway(ports []uint16) error {
	n.moved = map[uint16]uint16{}
	c := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var set error
		err := c.Control(func(fd uintptr) { set = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1) })
		return errors.Join(err, set)
	}}
	for _, port := range ports {
		l, err := c.Listen(context.Background(), "tcp4", netip.AddrPortFrom(n.Host, 0).String())
		if err != nil {
			return err
		}
		f, err := l.(*net.TCPListener).File()
		n.moved[uint16(l.Addr().(*net.TCPAddr).Port)] = port
		l.Close()
		if err != nil {
			return err
		}
		n.Gateway = append(n.Gateway, f)
	}
	return nil
}

// Moved says which address a connection to the gateway was for, to tell the watcher.
func (n *Network) Moved() map[string]string {
	all := map[string]string{}
	for real, asked := range n.moved {
		all[netip.AddrPortFrom(n.Host, real).String()] = netip.AddrPortFrom(n.Host, asked).String()
	}
	return all
}

// CloseGateway gives up box's own copies of the listeners.
func (n *Network) CloseGateway() {
	for _, f := range n.Gateway {
		f.Close()
	}
	n.Gateway = nil
}

func (n *Network) stopReports() {
	if n.reports != nil {
		n.reports.f.Close()
	}
}

func (n *Network) Close() error {
	close(n.stop)
	n.CloseGateway()
	n.stopReports()
	if n.DNS != nil {
		n.DNS.close()
	}
	return Teardown(n.id)
}

// Teardown removes everything Setup made. It works from the id alone, so it can
// also clean up after a run that was interrupted. The link goes first: no link, no traffic.
func Teardown(id string) error {
	unlock, err := state.Lock("network.lock")
	if err != nil {
		return err
	}
	defer unlock()
	var errs []error
	if err := os.Remove(memberFile(id)); err != nil && !os.IsNotExist(err) { // before its rules go
		errs = append(errs, err)
	}
	if l, err := netlink.LinkByName(linkName(id)); err == nil {
		errs = append(errs, netlink.LinkDel(l))
	}
	if _, err := os.Stat("/run/netns/" + NamespaceName(id)); err == nil {
		errs = append(errs, netns.DeleteNamed(NamespaceName(id)))
	}
	tables := map[string][]string{}
	for _, table := range []string{"filter", "nat"} {
		out, err := exec.Command("iptables", "-w", "10", "-t", table, "-S").Output()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var hooks, flush, remove []string
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, id) {
				continue
			}
			if c, ok := strings.CutPrefix(line, "-N "); ok {
				flush, remove = append(flush, "-F "+c), append(remove, "-X "+c)
			} else if r, ok := strings.CutPrefix(line, "-A "); ok && !strings.Contains(strings.Fields(r)[0], id) {
				// a rule in a shared chain, or in another member's
				hooks = append(hooks, "-D "+r)
			}
		}
		tables[table] = append(append(hooks, flush...), remove...)
	}
	errs = append(errs, iptablesRestore(tables))
	return errors.Join(errs...)
}
