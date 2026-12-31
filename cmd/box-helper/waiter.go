// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

// waitInside is the program that holds a ready sandbox open. It becomes the user's program, as process 1.
func waitInside() error {
	os.Stdout.Write([]byte{'.'})
	size := make([]byte, 4)
	if _, err := io.ReadFull(os.Stdin, size); err != nil {
		os.Exit(0) // never used
	}
	b := make([]byte, binary.BigEndian.Uint32(size))
	if _, err := io.ReadFull(os.Stdin, b); err != nil {
		return err
	}
	var c protocol.Command
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	return become(c)
}

// startNow does the same in a sandbox that was started for one command.
func startNow(args []string) error {
	var c protocol.Command
	if len(args) != 1 {
		return errors.New("now is started by box itself")
	}
	if err := json.Unmarshal([]byte(args[0]), &c); err != nil {
		return err
	}
	return become(c)
}

func become(c protocol.Command) error {
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "box: start program:", err)
		os.Exit(127)
	}
	if c.Work {
		if err := prepareWork(); err != nil {
			fail(err)
		}
	}
	if c.Dir != "" {
		if err := errors.Join(os.MkdirAll(c.Dir, 0o755), os.Chdir(c.Dir)); err != nil {
			fail(err)
		}
	}
	for _, e := range c.Env {
		k, v, _ := strings.Cut(e, "=")
		os.Setenv(k, v)
	}
	if !c.Stdin {
		null, err := os.Open("/dev/null")
		if err != nil {
			fail(err)
		}
		unix.Dup3(int(null.Fd()), 0, 0)
	}
	path, err := exec.LookPath(c.Args[0])
	if err != nil && !errors.Is(err, exec.ErrDot) {
		fail(err)
	}
	if c.Mark != "" {
		code, err := runAndSend(path, c)
		if err != nil {
			fail(err)
		}
		os.Exit(code)
	}
	fail(fmt.Errorf("%s: %w", c.Args[0], syscall.Exec(path, c.Args, os.Environ())))
	return nil
}
