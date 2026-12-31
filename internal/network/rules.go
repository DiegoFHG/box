// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package network

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/state"
)

// Someone clearing or reloading the server's firewall would remove a sandbox's limits while it runs.
// box therefore compares the rules it added after every change, and ends the run when any is gone.
// Linux reports changes made through nf_tables, which iptables uses on current systems. Where it uses
// the older interface, which reports nothing, box looks twice a second instead.

const (
	checkRules  = 500 * time.Millisecond // without reports
	checkAnyway = 10 * time.Second       // with reports, in case one is missed
	restRules   = 100 * time.Millisecond // between checks while many changes come in
)

// ruleReports receives a message from Linux for every change of the firewall.
type ruleReports struct{ f *os.File }

func openRuleReports() (*ruleReports, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20)
	if err := errors.Join(unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}),
		unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.NFNLGRP_NFTABLES)); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &ruleReports{os.NewFile(uintptr(fd), "firewall reports")}, nil
}

// changesRules tells whether a report is about a table, chain or rule, and not about lists of
// addresses, which other tools may change all the time.
func changesRules(b []byte) bool {
	for len(b) >= unix.NLMSG_HDRLEN {
		size := int(binary.NativeEndian.Uint32(b))
		kind := binary.NativeEndian.Uint16(b[4:])
		if kind>>8 == unix.NFNL_SUBSYS_NFTABLES {
			switch kind & 0xff {
			case unix.NFT_MSG_NEWTABLE, unix.NFT_MSG_DELTABLE, unix.NFT_MSG_NEWCHAIN, unix.NFT_MSG_DELCHAIN,
				unix.NFT_MSG_NEWRULE, unix.NFT_MSG_DELRULE:
				return true
			}
		}
		size = (size + 3) &^ 3
		if size < unix.NLMSG_HDRLEN || size > len(b) {
			return false
		}
		b = b[size:]
	}
	return false
}

// work tells whether adding this chain was reported, which proves that reports arrive here.
func (r *ruleReports) work(chain string) bool {
	r.f.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	defer r.f.SetReadDeadline(time.Time{})
	b := make([]byte, 64<<10)
	for {
		n, err := r.f.Read(b)
		if err != nil {
			return false
		}
		if changesRules(b[:n]) && bytes.Contains(b[:n], []byte(chain+"\x00")) {
			return true
		}
	}
}

// follow passes on that something changed, until the socket is closed. It then closes the channel.
func (r *ruleReports) follow() <-chan struct{} {
	c := make(chan struct{}, 1)
	go func() {
		defer close(c)
		b := make([]byte, 64<<10)
		for {
			n, err := r.f.Read(b)
			if err != nil && !errors.Is(err, unix.ENOBUFS) { // that one means too many to deliver
				return
			}
			if err != nil || changesRules(b[:n]) {
				select {
				case c <- struct{}{}:
				default:
				}
			}
		}
	}()
	return c
}

// currentRules lists the filter table as it was after the given moment. All runs on the server share
// one listing each time, so the cost does not grow with every sandbox.
func currentRules(after time.Time) ([]string, error) {
	unlock, err := state.Lock("rules.lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	cache := filepath.Join(state.Dir, "rules")
	if b, err := os.ReadFile(cache); err == nil {
		taken, rules, _ := strings.Cut(string(b), "\n")
		if ns, err := strconv.ParseInt(taken, 10, 64); err == nil {
			t := time.Unix(0, ns)
			if t.After(after) && !t.After(time.Now()) {
				return strings.Split(rules, "\n"), nil
			}
		}
	}
	taken := time.Now()
	out, err := exec.Command("iptables", "-w", "10", "-S").Output()
	if err != nil {
		return nil, fmt.Errorf("iptables -S: %w", err)
	}
	if err := os.WriteFile(cache+".new", fmt.Appendf(nil, "%d\n%s", taken.UnixNano(), out), 0o600); err != nil {
		return nil, err
	}
	return strings.Split(string(out), "\n"), os.Rename(cache+".new", cache)
}

// fixedRules picks the rules of one run that must never change. The chains for listed names and
// for other members are left out, because those do change, and only ever allow more.
func fixedRules(id string, rules []string) []string {
	chains := []string{chainOut(id), chainIn(id), chainAllow(id), chainDrop(id)}
	var fixed []string
	for _, r := range rules {
		f := strings.Fields(r)
		if len(f) < 2 || f[0] != "-A" || !strings.Contains(r, id) {
			continue
		}
		if slices.Contains(chains, f[1]) || !strings.HasPrefix(f[1], "BOX-") {
			fixed = append(fixed, r)
		}
	}
	return fixed
}

// WatchRules returns a channel that reports once if the rules of this run change.
func (n *Network) WatchRules() (<-chan error, error) {
	rules, err := currentRules(time.Now())
	if err != nil {
		return nil, err
	}
	want := fixedRules(n.id, rules)
	if len(want) < n.fixed {
		return nil, errors.New("the firewall rules are not in place")
	}
	since := time.Now()
	changed := make(chan error, 1)
	var reports <-chan struct{}
	every := checkRules
	if n.reports != nil {
		reports, every = n.reports.follow(), checkAnyway
	}
	go func() {
		failed := 0
		for {
			after := since
			select {
			case <-n.stop:
				return
			case _, ok := <-reports:
				after = time.Now()
				if !ok {
					reports, every = nil, checkRules
				}
			case <-time.After(every):
				if t := time.Now().Add(-every * 9 / 10); t.After(after) {
					after = t
				}
			}
			rules, err := currentRules(after)
			if err != nil {
				if failed++; failed < 3 {
					every = checkRules
					continue
				}
			} else if slices.Equal(want, fixedRules(n.id, rules)) {
				if failed > 0 && reports != nil {
					every = checkAnyway
				}
				failed = 0
				if reports != nil {
					time.Sleep(restRules)
				}
				continue
			}
			// Cut the connection first: that works at once and needs no firewall.
			if l, lerr := netlink.LinkByName(n.link); lerr == nil {
				err = errors.Join(err, netlink.LinkSetDown(l))
			}
			changed <- err
			return
		}
	}()
	return changed, nil
}
