// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// release is a file that its makers publish. Each version gets its own folder, and a link names the
// current one. Runs that began before an update therefore keep the files they started with.
type release struct {
	name, version, url, sum string
	bits                    int // of the checksum
}

func (r release) link() string { return filepath.Join(programs, r.name) }
func (r release) dir() string  { return r.link() + "-" + r.version }

// install puts the release in place, if the files named in needs are in it.
func (r release) install(needs ...string) error {
	if err := os.MkdirAll(programs, 0o755); err != nil {
		return err
	}
	fmt.Println("downloading", r.name, r.version)
	archive, err := r.download()
	if err != nil {
		return fmt.Errorf("could not download %s: %w", r.name, err)
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	tmp, err := os.MkdirTemp(programs, "new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := unpack(archive, strings.HasSuffix(r.url, ".zstd"), tmp); err != nil {
		return fmt.Errorf("could not unpack %s: %w", r.name, err)
	}
	for _, n := range needs {
		if _, err := os.Stat(filepath.Join(tmp, n)); err != nil {
			return fmt.Errorf("%s %s is not what box expects: %w", r.name, r.version, err)
		}
	}
	if err := os.RemoveAll(r.dir()); err != nil { // left by an update that was interrupted
		return err
	}
	if err := os.Rename(tmp, r.dir()); err != nil {
		return err
	}
	if p, err := exec.LookPath("restorecon"); err == nil {
		exec.Command(p, "-R", r.dir()).Run() // names for SELinux; does nothing where it is off
	}
	if err := r.use(); err != nil {
		return err
	}
	r.removeOld()
	return nil
}

func (r release) use() error {
	// Before box setup existed, gVisor was put here by hand, as a folder.
	if st, err := os.Lstat(r.link()); err == nil && st.IsDir() {
		if err := os.Rename(r.link(), r.link()+"-before-setup"); err != nil {
			return err
		}
	}
	next := r.link() + ".next"
	os.Remove(next)
	if err := os.Symlink(filepath.Base(r.dir()), next); err != nil {
		return err
	}
	return os.Rename(next, r.link())
}

// removeOld removes earlier versions that no sandbox uses any more.
func (r release) removeOld() {
	var inUse []byte
	files, _ := filepath.Glob(launchers + "/*")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		inUse = append(inUse, b...)
	}
	old, _ := filepath.Glob(r.link() + "-[0-9]*")
	for _, dir := range old {
		if dir != r.dir() && !bytes.Contains(inUse, []byte(dir+"/")) && !bytes.Contains(inUse, []byte(r.link()+"/")) {
			os.RemoveAll(dir)
		}
	}
}

func (r release) download() (*os.File, error) {
	client := http.Client{Timeout: 15 * time.Minute}
	resp, err := client.Get(r.url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", r.url, resp.Status)
	}
	f, err := os.CreateTemp(programs, "download-")
	if err != nil {
		return nil, err
	}
	var h hash.Hash = sha256.New()
	if r.bits == 512 {
		h = sha512.New()
	}
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if err == nil && hex.EncodeToString(h.Sum(nil)) != r.sum {
		err = errors.New("the checksum is wrong, so nothing was installed")
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

func unpack(f io.Reader, isZstd bool, dir string) error {
	var plain io.Reader
	if isZstd {
		z, err := zstd.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		plain = z
	} else {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		plain = z
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	t := tar.NewReader(plain)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
			err = root.Chmod(name, 0o755) // whatever the umask
		case tar.TypeReg:
			var out *os.File
			if out, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755); err != nil {
				return err
			}
			_, err = io.Copy(out, t)
			err = errors.Join(err, out.Chmod(0o755), out.Close())
		default:
			err = fmt.Errorf("unexpected kind of file: %s", h.Name)
		}
		if err != nil {
			return err
		}
	}
}
