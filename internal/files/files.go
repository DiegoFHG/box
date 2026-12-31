// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package files passes files in and out of sandboxes as one stream. Both sides check what they read.
package files

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/protocol"
)

var errDamaged = errors.New("the list of files is damaged")

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// Send writes the ordinary files below dir, and links too if the limits allow them. want can leave files out. It returns how many others
// had to be left out, because of what they are or because of the limits.
func Send(w io.Writer, dir string, limits protocol.FileLimits, want func(name string, st fs.FileInfo) bool) (skipped int64, err error) {
	header := func(h protocol.FileHeader) error {
		b, err := json.Marshal(h)
		if err != nil {
			return err
		}
		_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
		return err
	}
	root, err := os.OpenRoot(dir) // so that a link that appears now leads nowhere else
	if err != nil {
		return 0, errors.Join(err, header(protocol.FileHeader{})) // an empty list
	}
	defer root.Close()
	files, left := 0, limits.Bytes
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			skipped++
			return nil
		}
		if d.IsDir() {
			return nil
		}
		st, err := d.Info()
		if err == nil && want != nil && !want(name, st) {
			return nil
		}
		if err != nil || files >= limits.Files {
			skipped++
			return nil
		}
		if limits.Links && st.Mode().Type() == fs.ModeSymlink {
			if to, err := root.Readlink(name); err == nil {
				files++
				return header(protocol.FileHeader{Name: name, Link: to})
			}
		}
		if !st.Mode().IsRegular() || st.Size() > left {
			skipped++
			return nil
		}
		f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
		if err != nil {
			skipped++
			return nil
		}
		defer f.Close()
		if now, err := f.Stat(); err != nil || !now.Mode().IsRegular() {
			skipped++
			return nil
		}
		files++
		left -= st.Size()
		if err := header(protocol.FileHeader{Name: name, Size: st.Size(), Run: st.Mode()&0o111 != 0}); err != nil {
			return err
		}
		_, err = io.CopyN(w, io.MultiReader(f, zeros{}), st.Size()) // it may be getting shorter right now
		return err
	})
	if err != nil {
		return skipped, err
	}
	return skipped, header(protocol.FileHeader{Size: skipped})
}

// Receive hands each file to save, which has to read all of it.
func Receive(r io.Reader, limits protocol.FileLimits, save func(protocol.FileHeader, io.Reader) error) (skipped int64, err error) {
	space := limits.Bytes
	for n := 0; ; n++ {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return 0, errors.New("the list of files broke off")
		}
		length := binary.BigEndian.Uint32(size[:])
		if length > 64<<10 {
			return 0, errDamaged
		}
		b := make([]byte, length)
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, errors.New("the list of files broke off")
		}
		var h protocol.FileHeader
		if err := json.Unmarshal(b, &h); err != nil {
			return 0, errDamaged
		}
		if h.Name == "" {
			return max(0, h.Size), nil
		}
		if space -= h.Size; h.Size < 0 || space < 0 || n >= limits.Files || h.Link != "" && !limits.Links || !filepath.IsLocal(h.Name) || filepath.Clean(h.Name) != h.Name || h.Name == "." {
			return 0, errDamaged
		}
		if err := save(h, io.LimitReader(r, h.Size)); err != nil {
			return 0, err
		}
	}
}
