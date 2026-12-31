// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

// saver keeps the files of each run in a new folder inside the one given with --save. Whoever started
// box-mcp with sudo can change that folder at any time, so everything in it is done with their rights and not
// root's.
type saver struct {
	folder   string
	uid, gid int
}

func newSaver(folder string) (*saver, error) {
	s := &saver{}
	var err error
	if s.folder, err = filepath.Abs(folder); err != nil {
		return nil, err
	}
	if v := os.Getenv("SUDO_UID"); v != "" {
		uid, err1 := strconv.Atoi(v)
		gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		s.uid, s.gid = uid, gid
	}
	return s, s.asUser(func() error {
		st, err := os.Stat(s.folder)
		if err == nil && !st.IsDir() {
			err = errors.New("this is not a folder")
		}
		if err == nil {
			err = unix.Access(s.folder, unix.W_OK)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s.folder, err)
		}
		return nil
	})
}

// asUser runs f in a thread that has given up root for good. The thread ends with it.
func (s *saver) asUser(f func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked, so Go does not use the thread again
		if s.uid != 0 {
			if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, 0, 0, 0); e != 0 {
				done <- e
				return
			}
			if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, uintptr(s.gid), uintptr(s.gid), uintptr(s.gid)); e != 0 {
				done <- e
				return
			}
			if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(s.uid), uintptr(s.uid), uintptr(s.uid)); e != 0 {
				done <- e
				return
			}
		}
		done <- f()
	}()
	return <-done
}

func (s *saver) keep(run, from string, files []protocol.SavedFile) (string, error) {
	open := make([]*os.File, len(files)) // with root's rights, which the folder of the run needs
	defer func() {
		for _, f := range open {
			f.Close()
		}
	}()
	var err error
	for i, f := range files {
		if open[i], err = os.Open(filepath.Join(from, f.Name)); err != nil {
			return "", err
		}
	}
	folder := filepath.Join(s.folder, run)
	return folder, s.asUser(func() error {
		if err := os.Mkdir(folder, 0o755); err != nil {
			return err
		}
		root, err := os.OpenRoot(folder)
		if err != nil {
			return err
		}
		defer root.Close()
		for i, f := range files {
			if err := root.MkdirAll(filepath.Dir(f.Name), 0o755); err != nil {
				return err
			}
			w, err := root.OpenFile(f.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			if _, err = io.Copy(w, open[i]); errors.Join(err, w.Close()) != nil {
				return errors.Join(err, errors.New(f.Name))
			}
		}
		return nil
	})
}
