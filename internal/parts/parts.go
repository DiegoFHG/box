// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package parts carries the files that box contains: the helper and the two libraries for programs inside.
// The sources of the libraries are in src. build.sh builds all three.
package parts

import (
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed helper.bin
var HelperFile []byte

//go:embed helper.sum
var HelperSum string

//go:embed memory.bin
var MemoryFile []byte

//go:embed memory.sum
var MemorySum string

//go:embed fresh.bin
var FreshFile []byte

//go:embed fresh.sum
var FreshSum string

//go:embed src/keep.py
var KeepPython []byte

//go:embed src/keep.js
var KeepNode []byte

const partsDir = "/var/lib/box/helper"

// HelperPath and MemoryPath put these files on disk if they are not there yet. All sandboxes then share
// one copy in memory.
func HelperPath() (string, error) { return place(HelperFile, HelperSum) }

func MemoryPath() (string, error) { return place(MemoryFile, MemorySum) }

func place(content []byte, sum string) (string, error) {
	path := filepath.Join(partsDir, strings.TrimSpace(sum))
	if st, err := os.Stat(path); err == nil && st.Size() == int64(len(content)) {
		return path, nil
	}
	if err := os.MkdirAll(partsDir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(partsDir, "new-")
	if err != nil {
		return "", err
	}
	_, err = f.Write(content)
	err = errors.Join(err, f.Chmod(0o555), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	old, _ := os.ReadDir(partsDir) // from earlier versions of box
	for _, e := range old {
		if e.Name() == strings.TrimSpace(HelperSum) || e.Name() == strings.TrimSpace(MemorySum) {
			continue
		}
		if i, err := e.Info(); err == nil && time.Since(i.ModTime()) > time.Hour {
			os.Remove(filepath.Join(partsDir, e.Name()))
		}
	}
	return path, nil
}
