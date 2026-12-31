// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

func readFirewall(fd int, j *judge) {
	buf := make([]byte, 256<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		now := time.Now().UnixNano()
		if err == unix.ENOBUFS {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "the firewall (at least)", Count: 1})
			continue
		}
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			j.event(protocol.Event{Time: now, Type: "lost", Name: "the firewall (at least)", Count: 1})
			return
		}
		for b := buf[:n]; len(b) >= 20; {
			size := int(binary.LittleEndian.Uint32(b))
			if size < 20 || size > len(b) {
				break
			}
			if binary.LittleEndian.Uint16(b[4:]) == 4<<8 {
				if e, ok := firewallEvent(b[20:size]); ok {
					e.Time = now
					j.event(e)
				}
			}
			b = b[min(len(b), (size+3)&^3):]
		}
	}
}

func firewallEvent(b []byte) (protocol.Event, bool) {
	e := protocol.Event{Type: "firewall"}
	var pkt []byte
	for len(b) >= 4 {
		size, kind := int(binary.LittleEndian.Uint16(b)), binary.LittleEndian.Uint16(b[2:])&0x3fff
		if size < 4 || size > len(b) {
			break
		}
		switch kind {
		case 9:
			pkt = b[4:size]
		case 10:
			e.Result = string(b[4 : size-1])
		}
		b = b[min(len(b), (size+3)&^3):]
	}
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return e, false
	}
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	e.Addr = dst.String()
	head := int(pkt[0]&15) * 4
	switch pkt[9] {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		e.Proto = map[byte]string{6: "tcp", 17: "udp"}[pkt[9]]
		if len(pkt) >= head+4 {
			e.Name = strconv.Itoa(int(binary.BigEndian.Uint16(pkt[head:])))
			e.Addr = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(pkt[head+2:])).String()
		}
	case unix.IPPROTO_ICMP:
		e.Proto = "icmp"
	default:
		e.Proto = "protocol " + strconv.Itoa(int(pkt[9]))
	}
	return e, true
}
