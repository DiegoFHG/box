// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/opencontainers/image-spec/identity"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// Programs in Alpine images return memory and ask for it again all the time, which is slow in gVisor.
// box gives them its own memory library (internal/parts/src/memory.c), which asks less. Other images don't need it.

const (
	memoryInside = "/.box-memory.so"
	imagesDir    = "/var/lib/box/images"
)

// withMemoryLibrary adds the library, unless the image or the user already has a library to load first.
func withMemoryLibrary(path string, share bool) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		for _, e := range s.Process.Env {
			if strings.HasPrefix(e, "LD_PRELOAD=") {
				return nil
			}
		}
		s.Process.Env = append(s.Process.Env, "LD_PRELOAD="+memoryInside)
		if !share {
			return nil // it is among the packed parts
		}
		s.Mounts = append(s.Mounts, specs.Mount{Destination: memoryInside, Type: "bind", Source: path, Options: []string{"rbind", "ro"}})
		return nil
	}
}

// isAlpine tells whether the image uses musl, Alpine's C library. The answer is kept for the next runs.
func isAlpine(ctx context.Context, client *containerd.Client, image containerd.Image, id string) (bool, error) {
	known := filepath.Join(imagesDir, image.Target().Digest.Encoded())
	if b, err := os.ReadFile(known); err == nil {
		return string(b) == "musl", nil
	}
	answer := "other"
	err := lookInto(ctx, client, image, "look-"+id, func(root *os.Root) bool {
		for _, f := range []string{"lib/ld-musl-x86_64.so.1", "usr/lib/ld-musl-x86_64.so.1"} {
			if _, err := root.Lstat(f); err == nil {
				answer = "musl"
				return true
			}
		}
		return false
	})
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(imagesDir, 0o700); err != nil {
		return false, err
	}
	return answer == "musl", os.WriteFile(known, []byte(answer), 0o600)
}

// lookInto shows the layers of an image to found, the last one first, until that has what it wants.
func lookInto(ctx context.Context, client *containerd.Client, image containerd.Image, look string, found func(*os.Root) bool) error {
	layers, err := image.RootFS(ctx)
	if err != nil {
		return err
	}
	s := client.SnapshotService("")
	mounts, err := s.View(ctx, look, identity.ChainID(layers).String())
	if err != nil {
		return err
	}
	defer s.Remove(ctx, look)
	var dirs []string
	for _, m := range mounts {
		if m.Type == "bind" {
			dirs = append(dirs, m.Source)
		}
		for _, o := range m.Options {
			if l, ok := strings.CutPrefix(o, "lowerdir="); ok {
				dirs = append(dirs, strings.Split(l, ":")...)
			}
		}
	}
	for _, d := range dirs {
		root, err := os.OpenRoot(d) // an image's links must not lead out of it
		if err != nil {
			continue
		}
		done := found(root)
		root.Close()
		if done {
			break
		}
	}
	return nil
}
