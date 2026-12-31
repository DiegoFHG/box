// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package options

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Port is one -p. box listens on the server and passes connections on, so the server's firewall still applies.
type Port struct {
	Host   netip.Addr // invalid means every address
	Number uint16     // 0 means any free one
	Inside uint16
}

func (p Port) String() string {
	h := "*"
	if p.Host.IsValid() {
		h = p.Host.String()
	}
	return net.JoinHostPort(h, strconv.Itoa(int(p.Number))) + "->" + strconv.Itoa(int(p.Inside))
}

func parsePort(s string) (p Port, err error) {
	bad := fmt.Errorf("-p %q: use PORT:PORT, for example 8080:80, or 127.0.0.1:8080:80 for this server only", s)
	text := strings.TrimSuffix(s, "/tcp")
	if strings.HasSuffix(text, "/udp") {
		return p, fmt.Errorf("-p %q: only TCP ports can be published", s)
	}
	number := func(s string) uint16 {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return 0
		}
		return uint16(n)
	}
	i := strings.LastIndexByte(text, ':')
	if p.Inside = number(text[i+1:]); p.Inside == 0 {
		return p, bad
	}
	if i < 0 {
		return p, nil
	}
	text = text[:i]
	if i = strings.LastIndexByte(text, ':'); i >= 0 {
		if p.Host, err = netip.ParseAddr(strings.Trim(text[:i], "[]")); err != nil {
			return p, bad
		}
		if text = text[i+1:]; text == "" {
			return p, nil
		}
	}
	if p.Number = number(text); p.Number == 0 {
		return p, bad
	}
	return p, nil
}
