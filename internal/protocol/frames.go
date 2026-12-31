// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"path"
	"regexp"
)

// In a session, box and its program inside talk in frames, over that program's standard input and output.
// A run talks to the session's box process in the same way.
const (
	FrameTask   byte = 'T' // a Task: run it
	FrameFiles  byte = 'F' // part of a stream of files: before the task on the way in, after it on the way out
	FrameInput  byte = 'I' // for the program's standard input; an empty one ends it
	FrameTaken  byte = 'A' // the last input has been taken, so the next may come
	FrameSignal byte = 'S' // one byte: the signal
	FrameOutput byte = '1'
	FrameErrors byte = '2'
	FrameDone   byte = 'D' // a TaskDone, or an Answer
)

const maxFrame = 1 << 20

// Task is one command in a session.
type Task struct {
	Args  []string
	Env   []string
	Dir   string
	Input bool
	Out   bool // hand back what is new in OutInside
	Keep  bool // run it in an interpreter that stays
}

type TaskDone struct {
	Code int
	Lost bool // the interpreter that should have stayed has ended
}

func WriteFrame(w io.Writer, kind byte, b []byte) error {
	for first := true; first || len(b) > 0; first = false {
		n := min(len(b), maxFrame)
		f := make([]byte, 5, 5+n)
		f[0] = kind
		binary.BigEndian.PutUint32(f[1:], uint32(n))
		if _, err := w.Write(append(f, b[:n]...)); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func ReadFrame(r io.Reader) (kind byte, b []byte, err error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n > maxFrame {
		return 0, nil, errors.New("damaged message")
	}
	b = make([]byte, n)
	_, err = io.ReadFull(r, b)
	return head[0], b, err
}

var keepers = map[string]*regexp.Regexp{
	"/.box/keep.py": regexp.MustCompile(`^python[0-9.]*$`),
	"/.box/keep.js": regexp.MustCompile(`^node(js)?$`),
}

// Keeper is the file inside that lets this program run one file after another, or empty if there is none.
func Keeper(program string) string {
	for file, r := range keepers {
		if r.MatchString(path.Base(program)) {
			return file
		}
	}
	return ""
}

// Keepable tells whether --keep works with this program.
func Keepable(program string) bool { return Keeper(program) != "" }
