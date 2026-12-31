// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// fake public DNS server for tests; prints every name that reaches it
package main

import (
	"fmt"
	dm "golang.org/x/net/dns/dnsmessage"
	"net"
	"strings"
)

func main() {
	z := map[string][4]byte{"good.test-site.com": {1, 1, 1, 1}, "other.test-site.com": {9, 9, 9, 9}, "rebind.evil.com": {10, 77, 0, 10}, "meta.evil.com": {169, 254, 169, 254}, "ownpublic.company.com": {198, 51, 100, 7},
		"dynamodb.eu-west-1.amazonaws.com": {1, 1, 1, 1}, "oauth2.googleapis.com": {1, 1, 1, 1}, "storage.googleapis.com": {1, 1, 1, 1}, "s3.eu-west-1.amazonaws.com": {5, 5, 5, 5}, "box-one.s3.eu-west-1.amazonaws.com": {5, 5, 5, 5}, "box-two.s3.eu-west-1.amazonaws.com": {5, 5, 5, 5}}
	pc, err := net.ListenPacket("udp", "127.0.0.1:5399")
	if err != nil {
		panic(err)
	}
	b := make([]byte, 1500)
	for {
		n, f, _ := pc.ReadFrom(b)
		var m dm.Message
		if m.Unpack(b[:n]) != nil {
			continue
		}
		q := m.Questions[0]
		name := strings.TrimSuffix(q.Name.String(), ".")
		fmt.Println("UPSTREAM SAW", name)
		m.Response = true
		h := dm.ResourceHeader{Name: q.Name, Class: dm.ClassINET, TTL: 60}
		if name == "alias.evil.com" {
			t := dm.MustNewName("db.corp.internal.")
			m.Answers = []dm.Resource{{Header: h, Body: &dm.CNAMEResource{CNAME: t}}, {Header: dm.ResourceHeader{Name: t, Class: dm.ClassINET, TTL: 60}, Body: &dm.AResource{A: [4]byte{10, 0, 0, 5}}}}
		} else if name == "mixed.evil.com" {
			m.Answers = []dm.Resource{{Header: h, Body: &dm.AResource{A: [4]byte{1, 1, 1, 1}}}, {Header: h, Body: &dm.AResource{A: [4]byte{192, 168, 1, 1}}}}
		} else if a, ok := z[name]; ok {
			m.Answers = []dm.Resource{{Header: h, Body: &dm.AResource{A: a}}}
		} else {
			m.RCode = dm.RCodeNameError
		}
		o, _ := m.Pack()
		pc.WriteTo(o, f)
	}
}
