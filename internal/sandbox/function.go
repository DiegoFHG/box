// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/distribution/reference"
	"github.com/opencontainers/image-spec/identity"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/erofs"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/packages"
	"github.com/DiegoFHG/box/internal/parts"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

// Unless --container is given, a sandbox gets no file of the server at all. It runs from read-only
// images (see package erofs): the container image, box's own parts, the few files that differ per run, and the
// code given with --code. gVisor then holds only those images open, and does not start its file process.

const (
	packedDirPath = "/var/lib/box/packed"
	codeDirPath   = "/var/lib/box/code"
	packVersion   = "3" // change it when images are packed differently

	partsInside = "/.box"
	filesInside = "/.box/run"
	keepCode    = 24 * time.Hour
)

type packs struct{ image, parts, files, code, packages string }

// packImage returns the container image as one read-only file. The first use of an image makes it.
func packImage(ctx context.Context, client *containerd.Client, image containerd.Image, id string) (string, error) {
	path := filepath.Join(packedDirPath, image.Target().Digest.Encoded()+"-"+packVersion)
	if erofs.Complete(path) {
		return path, nil
	}
	unlock, err := state.Lock("pack.lock")
	if err != nil {
		return "", err
	}
	defer unlock()
	if erofs.Complete(path) { // another run was faster
		return path, nil
	}
	name := image.Name()
	if ref, err := reference.ParseDockerRef(name); err == nil {
		name = reference.FamiliarString(ref)
	}
	fmt.Fprintln(os.Stderr, "box: preparing", name, "for its first run")
	if err := prunePacked(ctx, client); err != nil {
		return "", err
	}
	config, err := image.Spec(ctx)
	if err != nil {
		return "", err
	}
	layers, err := image.RootFS(ctx)
	if err != nil {
		return "", err
	}
	s := client.SnapshotService("")
	look := "pack-" + id
	mounts, err := s.View(ctx, look, identity.ChainID(layers).String())
	if err != nil {
		return "", err
	}
	defer s.Remove(ctx, look)
	err = mount.WithReadonlyTempMount(ctx, mounts, func(dir string) error {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		defer root.Close()
		tree, err := erofs.Read(root, false)
		if err != nil {
			return err
		}
		tree.Mtime = 0 // of a folder on this server, not from the image
		prepareImage(tree, config.Config.WorkingDir)
		return writeFile(path, func(w io.Writer) error { return erofs.Write(w, tree) })
	})
	return path, err
}

// prepareImage adds the places that box fills when a sandbox starts.
func prepareImage(tree *erofs.Tree, workdir string) {
	for _, d := range []string{"/proc", "/sys", "/dev", "/run", "/tmp", options.CodeInside, protocol.WorkInside, partsInside, packages.Inside} {
		tree.Folder(d)
	}
	if workdir != "" {
		have := tree // a folder may be reached through a link, which must stay
		for _, n := range strings.Split(strings.Trim(filepath.Clean("/"+workdir), "/"), "/") {
			if n == "" {
				break
			}
			if have.Children[n] == nil {
				tree.Folder(workdir)
				break
			}
			if have = have.Children[n]; have.Kind() != unix.S_IFDIR {
				break
			}
		}
	}
	if etc := tree.Children["etc"]; etc == nil || etc.Kind() == unix.S_IFDIR {
		etc = tree.Folder("/etc")
		for _, f := range []string{"resolv.conf", "hosts", "hostname"} {
			etc.Children[f] = erofs.Link(filesInside + "/" + f)
		}
	}
	if tree.Children["node_modules"] == nil { // Node.js looks here last
		tree.Children["node_modules"] = erofs.Link(packages.Inside + "/node/node_modules")
	}
	tree.Children[filepath.Base(waiterPath)] = erofs.Link(partsInside + "/start")
	tree.Children[filepath.Base(memoryInside)] = erofs.Link(partsInside + "/memory.so")
}

// prunePacked removes what belongs to images that are gone. A running sandbox keeps its files open.
func prunePacked(ctx context.Context, client *containerd.Client) error {
	images, err := client.ListImages(ctx)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, i := range images {
		keep[i.Target().Digest.Encoded()+"-"+packVersion] = true
	}
	entries, err := os.ReadDir(packedDirPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			os.Remove(filepath.Join(packedDirPath, e.Name()))
		}
	}
	return nil
}

// packParts returns box's own files for inside: the waiting program and the memory library.
func packParts() (string, error) {
	path := filepath.Join(packedDirPath, "..", "parts-"+packVersion+"-"+strings.TrimSpace(parts.HelperSum)+"-"+strings.TrimSpace(parts.MemorySum)+"-"+strings.TrimSpace(parts.FreshSum)+"-"+keepSum())
	if erofs.Complete(path) {
		return path, nil
	}
	tree := erofs.Dir()
	tree.Folder("run")
	tree.Children["start"] = erofs.File(parts.HelperFile, 0o555)
	tree.Children["memory.so"] = erofs.File(parts.MemoryFile, 0o555)
	tree.Children["keep.py"] = erofs.File(parts.KeepPython, 0o444)
	tree.Children["keep.js"] = erofs.File(parts.KeepNode, 0o444)
	tree.Children["fresh.so"] = erofs.File(parts.FreshFile, 0o555)
	if err := writeFile(path, func(w io.Writer) error { return erofs.Write(w, tree) }); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "parts-*")) // from earlier versions of box
	for _, f := range old {
		if st, err := os.Stat(f); err == nil && f != path && time.Since(st.ModTime()) > time.Hour {
			os.Remove(f)
		}
	}
	return path, nil
}

func keepSum() string {
	sum := sha256.Sum256(append(parts.KeepPython[:len(parts.KeepPython):len(parts.KeepPython)], parts.KeepNode...))
	return hex.EncodeToString(sum[:8])
}

func PackOptions(o *options.Options) (err error) {
	if os.Geteuid() == 0 {
		if err := usePackages(o); err != nil {
			return err
		}
	}
	if o.Code == "" || o.CodeFile != "" || os.Geteuid() != 0 {
		return nil
	}
	if o.CodeFile, err = packCode(o.Code); err != nil {
		return fmt.Errorf("--code: %w", err)
	}
	return nil
}

// packCode copies the folder given with --code into an image. The same contents always give the same file.
func packCode(folder string) (string, error) {
	if err := os.MkdirAll(codeDirPath, 0o700); err != nil {
		return "", err
	}
	entries, _ := os.ReadDir(codeDirPath)
	for _, e := range entries {
		if i, err := e.Info(); err == nil && time.Since(i.ModTime()) > keepCode {
			os.Remove(filepath.Join(codeDirPath, e.Name()))
		}
	}
	made, sum, err := packFolder(folder, codeDirPath)
	if err != nil {
		return "", err
	}
	defer os.Remove(made)
	path := filepath.Join(codeDirPath, sum)
	if erofs.Complete(path) {
		now := time.Now()
		if os.Chtimes(path, now, now) == nil { // still in use
			return path, nil
		}
	}
	return path, os.Rename(made, path)
}

// writeFile makes a file that is either complete or not there.
func writeFile(path string, write func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = write(f); err == nil {
		err = errors.Join(f.Chmod(0o400), f.Sync())
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// fileTree holds the files that differ per run.
func fileTree(files map[string]string) *erofs.Tree {
	tree := erofs.Dir()
	for name, text := range files {
		tree.Children[name] = erofs.File([]byte(text), 0o444)
	}
	return tree
}

// functionConfig applies the image's settings except its user, which is always nobody.
func functionConfig(image containerd.Image, o *options.Options) oci.SpecOpts {
	return func(ctx context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		i, err := image.Spec(ctx)
		if err != nil {
			return err
		}
		args := imageArgs(i, o)
		if o.Session {
			args = []string{waiterPath, "session"}
		}
		if len(args) == 0 {
			return errors.New("the image names no program, so give a command after it")
		}
		s.Process.Args = args
		s.Process.Env = append(s.Process.Env, i.Config.Env...)
		s.Process.Cwd = "/"
		if i.Config.WorkingDir != "" {
			s.Process.Cwd = i.Config.WorkingDir
		}
		if o.Code != "" {
			s.Process.Cwd = options.CodeInside
		}
		if o.Work && !o.Held && !o.Session {
			b, err := json.Marshal(protocol.Command{Args: args, Dir: o.Workdir, Stdin: true, Work: true, Large: o.Install, Mark: o.Mark})
			if err != nil {
				return err
			}
			s.Process.Args = []string{waiterPath, "now", string(b)}
		}
		return nil
	}
}

func imageArgs(i imagespec.Image, o *options.Options) []string {
	if o.Entrypoint != "" {
		return append([]string{o.Entrypoint}, o.Args...)
	}
	if len(o.Args) > 0 {
		return append(slices.Clone(i.Config.Entrypoint), o.Args...)
	}
	return append(slices.Clone(i.Config.Entrypoint), i.Config.Cmd...)
}

// withPacks makes the images the sandbox's only files.
func withPacks(p *packs, o *options.Options) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		s.Root = &specs.Root{Path: protocol.EmptyDir, Readonly: true}
		if s.Annotations == nil {
			s.Annotations = map[string]string{}
		}
		s.Annotations["dev.gvisor.spec.rootfs.source"] = p.image
		s.Annotations["dev.gvisor.spec.rootfs.type"] = "erofs"
		if len(o.Programs) > 0 {
			// Only with an overlay does gVisor report whether a program's file came with the image,
			// and it leaves the overlay out for a read-only root. The files still belong to root.
			s.Root.Readonly = false
			s.Annotations["dev.gvisor.spec.rootfs.overlay"] = "memory"
		}
		add := func(inside, file string) {
			s.Mounts = append(s.Mounts, specs.Mount{Destination: inside, Type: "erofs", Source: file, Options: []string{"ro", "nosuid", "nodev"}})
		}
		add(partsInside, p.parts)
		add(filesInside, p.files)
		if p.code != "" {
			add(options.CodeInside, p.code)
		}
		if p.packages != "" {
			add(packages.Inside, p.packages)
		}
		return nil
	}
}

// packFolder writes a folder as an image, to a new file in another one. It returns that file and the sum of its contents.
func packFolder(folder, into string) (file, sum string, err error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	tree, err := erofs.Read(root, true)
	if err != nil {
		return "", "", err
	}
	f, err := os.CreateTemp(into, "new-")
	if err != nil {
		return "", "", err
	}
	h := sha256.New()
	err = erofs.Write(io.MultiWriter(f, h), tree)
	if err = errors.Join(err, f.Chmod(0o400), f.Close()); err != nil {
		os.Remove(f.Name())
		return "", "", err
	}
	return f.Name(), hex.EncodeToString(h.Sum(nil)), nil
}
