// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package drop takes away the rights of box's own processes that handle what comes from a sandbox.
package drop

import (
	"errors"
	"math/rand/v2"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

// Privileges leaves the process with an empty folder, a user of its own, at most this many open files, and the capabilities named.
func Privileges(files uint64, caps ...int) error {
	id := 1_900_000_000 + rand.IntN(1<<24)                                                                                                                      // nobody else's user, so no other process can touch it
	for what, max := range map[int]uint64{unix.RLIMIT_NOFILE: files, unix.RLIMIT_FSIZE: 2 * (protocol.MaxHistory + protocol.MaxLookups), unix.RLIMIT_CORE: 1} { // with 0, its memory could still be dumped to a program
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
