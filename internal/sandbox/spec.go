// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/DiegoFHG/box/internal/erofs"
	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/protocol"
)

func writeFiles(dir, id string, o *options.Options, n *network.Network) error {
	dns, hosts := "# box: network is off\n", "127.0.0.1 localhost\n"
	if n != nil && n.DNS == nil {
		hosts += n.IP.String() + " " + id + "\n"
	}
	if n != nil && n.DNS != nil {
		dns = "nameserver " + n.Host.String() + "\n"
		hosts += n.IP.String() + " " + id + "\n"
	}
	overlay := "root:self"
	if !o.Container {
		overlay = "none"
	}
	if o.Container && o.Disk > 0 {
		overlay += ",size=" + strconv.FormatInt(o.Disk, 10)
	}
	if o.Name != "" {
		hosts = strings.Replace(hosts, " "+id+"\n", " "+id+" "+o.Name+"\n", 1)
	}
	launcher := filepath.Join(launcherDir, id)
	script := fmt.Sprintf("#!/bin/sh\nexec '%s' --platform=systrap --network=sandbox --net-raw=false --host-uds=none --overlay2=%s --pod-init-config='%s' \"$@\"\n",
		filepath.Join(gvisorDir(), "runsc"), overlay, filepath.Join(dir, "trace.json"))
	if !o.Container || o.Strict {
		// With direct file access off, gVisor opens nothing on the server itself, so it drops the
		// sentry (the process that runs the sandbox's syscalls) to nobody with no capabilities. A
		// function never needs it, so it is always off there. A container in --strict gets the same:
		// the one process that handles untrusted syscalls no longer runs as root, at the cost of
		// slower host-file access. The gofer still runs privileged to read the container's rootfs.
		script = strings.Replace(script, " --platform", " --directfs=false --platform", 1)
	}
	if o.Restore != "" {
		script = strings.Replace(script, "\n", "\n"+startFrom(o.Restore), 1)
	}
	if err := os.MkdirAll(launcherDir, 0o700); err != nil {
		return err
	}
	if !o.Container {
		// Always the same length, so that a saved function finds its files where they were.
		dns, hosts = fmt.Sprintf("%-64s\n", strings.TrimSpace(dns)), hosts+strings.Repeat("\n", max(0, 256-len(hosts)))
	}
	files := map[string]string{"resolv.conf": dns, "hosts": hosts, "hostname": id + "\n"}
	for n, b := range o.GatewayFiles {
		files[n] = string(b)
	}
	if o.Container {
		for name, text := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				return err
			}
		}
	} else {
		f, err := os.OpenFile(filepath.Join(dir, "files"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o400)
		if err != nil {
			return err
		}
		if err := errors.Join(erofs.Write(f, fileTree(files)), f.Close()); err != nil {
			return err
		}
	}
	return os.WriteFile(launcher, []byte(script), 0o700)
}

func spec(id, dir string, o *options.Options, image containerd.Image, waiter, library string, packed *packs) []oci.SpecOpts {
	// The image's own variables come first, then ours, then the user's.
	config := functionConfig(image, o)
	if o.Container {
		config = oci.Compose(imageConfig(image, o), neverRoot(o.User), oci.WithoutRunMount) // images keep prepared folders in /run
	}
	opts := []oci.SpecOpts{clearEnv, config, defaultPath, oci.WithHostname(id)}
	if o.Workdir != "" && !o.Work {
		opts = append(opts, oci.WithProcessCwd(o.Workdir))
	}
	if o.TTY {
		opts = append(opts, oci.WithTTY, oci.WithEnv([]string{"TERM=xterm-256color"}))
	}
	if o.Strict {
		opts = append(opts, oci.WithEnv([]string{"HOME=/tmp"}))
	}
	opts = append(opts, oci.WithEnv(o.Env))
	if o.GatewayEnv != nil {
		opts = append(opts, func(ctx context.Context, c oci.Client, k *containers.Container, s *oci.Spec) error {
			return oci.WithEnv(o.GatewayEnv(s.Process.Env))(ctx, c, k, s)
		})
	}
	opts = append(opts, oci.WithNoNewPrivileges,
		oci.WithMemoryLimit(uint64(o.Memory)), oci.WithMemorySwap(o.Memory),
		oci.WithCPUCFS(int64(o.CPUs*100000), 100000), oci.WithPidsLimit(o.PIDs))
	opts = append(opts, oci.WithLinuxNamespace(specs.LinuxNamespace{Type: specs.NetworkNamespace, Path: "/run/netns/" + network.NamespaceName(id)}))
	var mounts []specs.Mount
	if o.Held && o.Restore == "" {
		opts = append(opts, oci.WithProcessArgs(waiterPath, "inside"))
		if o.Container {
			mounts = append(mounts, specs.Mount{Destination: waiterPath, Type: "bind", Source: waiter, Options: []string{"rbind", "ro"}})
		}
	}
	if o.Container {
		for _, f := range []string{"resolv.conf", "hosts", "hostname"} {
			mounts = append(mounts, specs.Mount{Destination: "/etc/" + f, Type: "bind", Source: filepath.Join(dir, f), Options: []string{"rbind", "ro"}})
		}
		for n := range o.GatewayFiles {
			mounts = append(mounts, specs.Mount{Destination: filesInside + "/" + n, Type: "bind", Source: filepath.Join(dir, n), Options: []string{"rbind", "ro"}})
		}
	}
	for _, f := range o.Folders {
		mode := "ro"
		if f.Write {
			mode = "rw"
		}
		mounts = append(mounts, specs.Mount{Destination: f.Inside, Type: "bind", Source: f.Host, Options: []string{"rbind", "rprivate", mode}})
	}
	if o.Strict {
		scratch := "size=256m"
		if o.Layer != "" {
			scratch = fmt.Sprintf("size=%d", o.Memory)
		}
		mounts = append(mounts, specs.Mount{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777", scratch}})
		if o.Work {
			mounts = append(mounts, specs.Mount{Destination: protocol.WorkInside, Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777", "size=256m"}})
		}
		opts = append(opts, oci.WithCapabilities(nil),
			func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
				s.Process.User = specs.User{UID: 65534, GID: 65534}
				s.Root.Readonly = len(o.Programs) == 0 // see withPacks
				return nil
			})
		if o.Layer != "" {
			opts = append(opts, asRoot)
		}
	}
	opts = append(opts, oci.WithMounts(mounts))
	if packed != nil {
		opts = append(opts, withPacks(packed, o))
	}
	if library != "" {
		opts = append(opts, withMemoryLibrary(library, o.Container))
	}
	if o.Snapshot || o.Session {
		opts = append(opts, withFreshLibrary)
	}
	return opts
}

// imageConfig applies the image's settings, with --entrypoint taking the place of its own.
func clearEnv(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	s.Process.Env = nil
	return nil
}

func defaultPath(ctx context.Context, c oci.Client, k *containers.Container, s *oci.Spec) error {
	for _, e := range s.Process.Env {
		if strings.HasPrefix(e, "PATH=") {
			return nil
		}
	}
	return oci.WithDefaultPathEnv(ctx, c, k, s)
}

func imageConfig(image containerd.Image, o *options.Options) oci.SpecOpts {
	if o.Entrypoint == "" {
		return oci.WithImageConfigArgs(image, o.Args)
	}
	return oci.Compose(oci.WithImageConfig(image), oci.WithProcessArgs(append([]string{o.Entrypoint}, o.Args...)...))
}

// asRoot is for builds only, because installers of system packages expect it. This root exists only inside the
// sandbox: gVisor itself still runs as nobody on the server, and has none of these capabilities there.
func asRoot(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	s.Process.User = specs.User{}
	s.Root.Readonly = false
	s.Process.Env = append(slices.DeleteFunc(s.Process.Env, func(e string) bool { return strings.HasPrefix(e, "HOME=") }), "HOME=/root")
	caps := []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETUID", "CAP_SYS_CHROOT"}
	s.Process.Capabilities = &specs.LinuxCapabilities{Bounding: caps, Effective: caps, Permitted: caps}
	return nil
}

// neverRoot sets the user of a container. An image made for root runs as nobody instead. What counts is
// the number, because an image can give root any name.
func neverRoot(user string) oci.SpecOpts {
	return func(ctx context.Context, client oci.Client, c *containers.Container, s *oci.Spec) error {
		if user != "" {
			name, _, _ := strings.Cut(user, ":")
			if err := oci.Compose(oci.WithUser(user), oci.WithAdditionalGIDs(name))(ctx, client, c, s); err != nil {
				return fmt.Errorf("--user %q: %w", user, err)
			}
			if s.Process.User.UID == 0 {
				return options.ErrRoot
			}
		}
		if s.Process.User.UID == 0 {
			s.Process.User = specs.User{UID: 65534, GID: 65534}
			s.Process.Env = append(slices.DeleteFunc(s.Process.Env, func(e string) bool { return strings.HasPrefix(e, "HOME=") }), "HOME=/tmp")
		}
		return oci.WithCapabilities(nil)(ctx, client, c, s)
	}
}
