// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package network

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DiegoFHG/box/internal/state"
)

// member is a running sandbox that joined one or more networks. A network is only a name that
// members have in common: there is nothing to create or remove, and no traffic passes unless
// both sides joined. The file is written and removed under network.lock, together with the rules.
type member struct {
	ID       string
	Name     string
	IP       netip.Addr
	Networks []string
}

func memberFile(id string) string { return filepath.Join(state.RunsDir, id, "member.json") }

func (m member) save() error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(memberFile(m.ID), b, 0o600)
}

func (m member) shares(networks []string) bool {
	return slices.ContainsFunc(networks, func(n string) bool { return slices.Contains(m.Networks, n) })
}

func members() ([]member, error) {
	files, err := filepath.Glob(memberFile("*"))
	if err != nil {
		return nil, err
	}
	var list []member
	for _, f := range files {
		b, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue // it has just ended
		}
		var m member
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, nil
}

// openTo lets one member call another. The rules name both interfaces, which belong to one run
// each, so they cannot outlive either side or reach whoever gets the address next.
// Either sandbox's own rules may come first in FORWARD, so both get one.
func openTo(from, to member) []string {
	pass := " -j " + chainAllow(from.ID) // recorded in the caller's history
	return []string{
		"-A " + chainPeers(from.ID) + " -o " + linkName(to.ID) + " -d " + to.IP.String() + pass,
		"-A " + chainCallers(to.ID) + " -i " + linkName(from.ID) + " -s " + from.IP.String() + " -d " + to.IP.String() + pass,
	}
}

func findMember(self string, networks []string, name string) (netip.Addr, bool) {
	list, err := members()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, m := range list {
		if m.ID != self && m.Name != "" && strings.EqualFold(m.Name, name) && m.shares(networks) && state.Alive(m.ID) {
			return m.IP, true
		}
	}
	return netip.Addr{}, false
}
