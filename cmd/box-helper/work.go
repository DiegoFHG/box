// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

// This part runs inside the sandbox, as the same user as the program. It has no more rights than the program
// has, and box trusts nothing it sends.

// prepareWork copies the code to the work folder and goes there.
func prepareWork() error {
	if _, err := os.Stat(protocol.CodeInside); err == nil {
		if err := copyTree(protocol.CodeInside, protocol.WorkInside); err != nil {
			return fmt.Errorf("copy the code to %s: %w", protocol.WorkInside, err)
		}
	}
	return errors.Join(os.MkdirAll(protocol.OutInside, 0o755), os.Chdir(protocol.WorkInside))
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(from, path)
		if err != nil || name == "." {
			return err
		}
		target := filepath.Join(to, name)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o755)
		case d.Type() == fs.ModeSymlink:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case !d.Type().IsRegular():
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644|st.Mode().Perm()&0o111)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		return errors.Join(err, out.Close())
	})
}

// runAndSend runs the program next to this one, ends whatever it leaves running, and sends its files.
func runAndSend(path string, c protocol.Command) (int, error) {
	sig := make(chan os.Signal, 16)
	signal.Notify(sig)
	cmd := &exec.Cmd{Path: path, Args: c.Args, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	go func() {
		for s := range sig {
			if s != syscall.SIGCHLD && s != syscall.SIGURG && s != syscall.SIGPIPE {
				cmd.Process.Signal(s)
			}
		}
	}()
	cmd.Wait()
	code := cmd.ProcessState.ExitCode()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		code = 128 + int(ws.Signal())
	}
	// As process 1 it would have taken these with it. They must not write between the files.
	unix.Kill(-1, unix.SIGKILL)
	for {
		if _, err := unix.Wait4(-1, nil, 0, nil); err != nil && err != unix.EINTR {
			break
		}
	}
	if err := sendFiles(os.Stdout, c.Mark); err != nil {
		fmt.Fprintln(os.Stderr, "box: could not hand back all files:", err)
	}
	return code, nil
}

func sendFiles(w io.Writer, mark string) error {
	if _, err := io.WriteString(w, mark); err != nil {
		return err
	}
	header := func(h protocol.FileHeader) error {
		b, err := json.Marshal(h)
		if err != nil {
			return err
		}
		_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
		return err
	}
	files, left, skipped := 0, int64(protocol.MaxFileBytes), int64(0)
	err := filepath.WalkDir(protocol.OutInside, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			skipped++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		st, err := d.Info()
		if err != nil || !st.Mode().IsRegular() || files >= protocol.MaxFiles || st.Size() > left {
			skipped++
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			skipped++
			return nil
		}
		defer f.Close()
		name, err := filepath.Rel(protocol.OutInside, path)
		if err != nil {
			return err
		}
		files++
		left -= st.Size()
		if err := header(protocol.FileHeader{Name: name, Size: st.Size(), Run: st.Mode()&0o111 != 0}); err != nil {
			return err
		}
		_, err = io.CopyN(w, f, st.Size())
		return err
	})
	if err != nil {
		return err
	}
	return header(protocol.FileHeader{Size: skipped})
}
