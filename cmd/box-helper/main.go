// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Command box-helper is the small program that box carries inside itself. On the server it is the watcher and
// the guard of a run, each without privileges; inside a ready sandbox it waits for the command, and
// inside a session it runs them.
package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

func main() {
	err := errors.New("box starts this program by itself")
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "watch":
			err = watch(os.Args[2:])
		case "guard":
			err = runGuard()
		case "inside":
			err = waitInside()
		case "session":
			err = runSession()
		case "now":
			err = startNow(os.Args[2:])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "box:", err)
		os.Exit(125)
	}
}

// dropPrivileges leaves the process with an empty folder, a user of its own and the capabilities named.
func dropPrivileges(caps ...int) error {
	id := 1_900_000_000 + rand.IntN(1<<24) // nobody else's user, so no other process can touch it
	for what, max := range map[int]uint64{unix.RLIMIT_NOFILE: 32, unix.RLIMIT_FSIZE: 2 * (protocol.MaxHistory + protocol.MaxLookups), unix.RLIMIT_CORE: 0} {
		if err := unix.Setrlimit(what, &unix.Rlimit{Cur: max, Max: max}); err != nil {
			return err
		}
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	if len(caps) > 0 {
		if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0, 0, 0, 0); e != 0 {
			return e
		}
	}
	if err := errors.Join(unix.Chroot(protocol.EmptyDir), unix.Chdir("/"), syscall.Setgroups(nil),
		syscall.Setresgid(id, id, id), syscall.Setresuid(id, id, id)); err != nil {
		return err
	}
	return keepOnly(caps...)
}

// keepOnly reduces every thread to the given capabilities. The user must already be switched.
func keepOnly(caps ...int) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	for _, c := range caps {
		data[c/32].Effective |= 1 << (c % 32)
		data[c/32].Permitted |= 1 << (c % 32)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	return nil
}
