// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
)

// A layer is a tar with what one step of a build changed.

const (
	maxLayer      = 32 << 30
	maxLayerFiles = 1_000_000
)

// These are box's own places inside, or empty in every sandbox.
var notInLayers = []string{"proc", "sys", "dev", "run", "tmp", options.CodeInside[1:], protocol.WorkInside[1:], partsInside[1:],
	filepath.Base(waiterPath), filepath.Base(memoryInside), "etc/resolv.conf", "etc/hosts", "etc/hostname"}

// cleanLayer turns gVisor's tar into one for images. gVisor marks what was deleted the way overlayfs does, and
// images do it with file names. The contents are up to the sandbox, so only files, folders and links get through.
func cleanLayer(from io.Reader, to io.Writer) error {
	r, w := tar.NewReader(from), tar.NewWriter(to)
	deleted, dropped := map[string]bool{}, map[string]bool{}
	var total int64
	for n := 0; ; n++ {
		h, err := r.Next()
		if err == io.EOF {
			return w.Close()
		}
		if err != nil {
			return err
		}
		if total += h.Size; total > maxLayer || n > maxLayerFiles {
			return fmt.Errorf("the build made more than %d files or %d GB", maxLayerFiles, maxLayer>>30)
		}
		name := inLayer(h.Name)
		dir, base := path.Split(name)
		if name == "" || strings.HasPrefix(base, ".wh.") || slices.ContainsFunc(notInLayers, func(p string) bool { return name == p || strings.HasPrefix(name, p+"/") }) {
			dropped[name] = true
			continue
		}
		link := h.Linkname
		if h.Typeflag == tar.TypeLink {
			link = inLayer(link)
			if dropped[link] {
				dropped[name] = true
				continue
			}
		}
		if h.Typeflag == tar.TypeChar && h.Devmajor == 0 && h.Devminor == 0 || h.Typeflag == tar.TypeLink && deleted[link] {
			deleted[name] = true
			if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: dir + ".wh." + base, ModTime: h.ModTime}); err != nil {
				return err
			}
			continue
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink:
		default:
			dropped[name] = true
			continue
		}
		clean := &tar.Header{Typeflag: h.Typeflag, Name: name, Linkname: link, Size: h.Size, Mode: h.Mode & 0o7777, Uid: h.Uid, Gid: h.Gid, ModTime: h.ModTime}
		if h.Typeflag == tar.TypeDir {
			clean.Name += "/"
		}
		if err := w.WriteHeader(clean); err != nil {
			return err
		}
		if _, err := io.Copy(w, r); err != nil {
			return err
		}
		if h.PAXRecords["SCHILY.xattr.trusted.overlay.opaque"] == "y" { // nothing below it comes from the image
			if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name + "/.wh..wh..opq", ModTime: h.ModTime}); err != nil {
				return err
			}
		}
	}
}

func inLayer(name string) string { return path.Clean("/" + name)[1:] }

// copyLayer writes one file or folder of the project as a layer. It never follows a link out of the project. The sum is the
// same for the same contents.
func copyLayer(root *os.Root, from, to string, out io.Writer, leaveOut ...string) (sum string, err error) {
	h, w := sha256.New(), tar.NewWriter(out)
	add := func(name string, d fs.DirEntry) error {
		st, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, name)
		if err != nil {
			return err
		}
		t := &tar.Header{Name: path.Join(to, rel)[1:], Mode: 0o644, ModTime: st.ModTime()}
		if st.IsDir() || st.Mode()&0o111 != 0 {
			t.Mode = 0o755
		}
		var f *os.File
		switch st.Mode().Type() {
		case 0:
			t.Typeflag, t.Size = tar.TypeReg, st.Size()
			if f, err = root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0); err != nil {
				return err
			}
			defer f.Close()
		case fs.ModeDir:
			t.Typeflag, t.Name = tar.TypeDir, t.Name+"/"
		case fs.ModeSymlink:
			t.Typeflag, t.Mode = tar.TypeSymlink, 0o777
			if t.Linkname, err = root.Readlink(name); err != nil {
				return err
			}
		default:
			return nil
		}
		fmt.Fprintf(h, "%q %q %o %d %d\n", t.Name, t.Linkname, t.Mode, t.Typeflag, t.Size)
		if err := w.WriteHeader(t); err != nil {
			return err
		}
		if f != nil {
			if n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(f, t.Size)); err != nil || n != t.Size {
				return errors.Join(err, fmt.Errorf("%s changed while it was read", name))
			}
		}
		return nil
	}
	err = fs.WalkDir(root.FS(), from, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == ".git" || slices.Contains(leaveOut, name) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		return add(name, d)
	})
	return hex.EncodeToString(h.Sum(nil)), errors.Join(err, w.Close())
}
