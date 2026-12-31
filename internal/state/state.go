// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package state keeps track of which box process owns which run.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	Dir     = "/run/box"
	RunsDir = Dir + "/runs"
)

// Lock waits for its turn. The lock also ends when the process does.
func Lock(name string) (func(), error) {
	if err := os.MkdirAll(Dir, 0o711); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(Dir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func OwnerOf(id string) (int, error) {
	b, err := os.ReadFile(filepath.Join(RunsDir, id, "owner"))
	if err != nil {
		return 0, err
	}
	pid, _, _ := strings.Cut(string(b), " ")
	return strconv.Atoi(pid)
}

// SignalOwner signals the box process of a run. It checks a handle again after opening it, so that a
// reused process number is never signalled.
func SignalOwner(id string, s syscall.Signal) error {
	pid, err := OwnerOf(id)
	if err != nil {
		return nil // it has just ended
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil || !Alive(id) {
		return nil
	}
	defer unix.Close(fd)
	return unix.PidfdSendSignal(fd, s, nil, 0)
}

var RunID = regexp.MustCompile(`^[0-9a-f]{12}$`)

func NewID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Claim records which process owns a run, so that a later run can clean up if it dies.
func Claim(id string) (string, error) {
	if err := os.MkdirAll(RunsDir, 0o711); err != nil {
		return "", err
	}
	start, err := startTime(os.Getpid())
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(Dir, "new-")
	if err != nil {
		return "", err
	}
	os.Chmod(tmp, 0o711)
	if err := os.WriteFile(filepath.Join(tmp, "owner"), []byte(fmt.Sprintf("%d %s", os.Getpid(), start)), 0o600); err != nil {
		return "", err
	}
	dir := filepath.Join(RunsDir, id)
	return dir, os.Rename(tmp, dir)
}

func startTime(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 20 {
		return "", errors.New("unexpected /proc format")
	}
	if f[0] == "Z" || f[0] == "X" { // dead, but its parent has not noticed
		return "", os.ErrProcessDone
	}
	return f[19], nil
}

func Alive(id string) bool {
	b, err := os.ReadFile(filepath.Join(RunsDir, id, "owner"))
	if err != nil {
		return false
	}
	var pid int
	var start string
	if _, err := fmt.Sscan(string(b), &pid, &start); err != nil {
		return false
	}
	now, err := startTime(pid)
	return err == nil && now == start
}
