// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/DiegoFHG/box/internal/options"
)

const maxConnections = 1024 // for one published port

type forwarder struct {
	listeners []net.Listener
	mu        sync.Mutex
	open      map[net.Conn]bool
}

// listen claims the ports before anything else starts, and fills in the numbers that were left open.
func (f *forwarder) listen(ports []options.Port) error {
	f.open = map[net.Conn]bool{}
	for i := range ports {
		h := ""
		if ports[i].Host.IsValid() {
			h = ports[i].Host.String()
		}
		l, err := net.Listen("tcp", net.JoinHostPort(h, strconv.Itoa(int(ports[i].Number))))
		if err != nil {
			f.close()
			return fmt.Errorf("port %d: %w", ports[i].Number, err)
		}
		ports[i].Number = uint16(l.Addr().(*net.TCPAddr).Port)
		f.listeners = append(f.listeners, l)
	}
	return nil
}

func (f *forwarder) serve(ip netip.Addr, ports []options.Port) {
	for i, l := range f.listeners {
		to := netip.AddrPortFrom(ip, ports[i].Inside).String()
		slots := make(chan struct{}, maxConnections)
		go func() {
			for {
				slots <- struct{}{}
				c, err := l.Accept()
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil {
					<-slots
					time.Sleep(10 * time.Millisecond)
					continue
				}
				go func() {
					defer func() { <-slots }()
					f.pass(c.(*net.TCPConn), to)
				}()
			}
		}()
	}
}

func (f *forwarder) track(c net.Conn) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open[c] = true
	return func() {
		c.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.open, c)
	}
}

func (f *forwarder) pass(a *net.TCPConn, to string) {
	defer f.track(a)()
	c, err := net.DialTimeout("tcp", to, 5*time.Second)
	if err != nil {
		a.SetLinger(0) // the caller sees a refused connection, not an empty answer
		return
	}
	defer f.track(c)()
	b := c.(*net.TCPConn)
	done := make(chan struct{})
	half := func(dst, src *net.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil { // broken on one side is broken on both, not a clean end
			dst.SetLinger(0)
			src.SetLinger(0)
			dst.Close()
			src.Close()
		}
		dst.CloseWrite()
	}
	go func() { half(b, a); close(done) }()
	half(a, b)
	<-done
}

func (f *forwarder) close() {
	for _, l := range f.listeners {
		l.Close()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.open {
		c.Close()
	}
}
