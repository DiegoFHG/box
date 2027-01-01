// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Package setup installs the programs that box needs next to it: gVisor, and containerd where the
// server has no usable one. Running it again brings them to the versions that this box was tested with.
package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"

	"github.com/DiegoFHG/box/internal/state"
)

// To move to a newer release, change the version and the checksum that its makers publish next to the
// file, then run the tests.
var (
	gvisor = release{
		name: "gvisor", version: "20261231.0", bits: 512,
		url: "https://storage.googleapis.com/gvisor/releases/release/20261231.0/x86_64/gvisor.tar.zstd",
		sum: "ea2c99d0312d741d870e62ce0d4fdaf2de23b473a32056da5d4e40023ce3bc29abbb4295eafd3e1142f5c6ca83e98724870e890998160ec33ea0274fec526eb2",
	}
	ownContainerd = release{
		name: "containerd", version: "2.4.4", bits: 256,
		url: "https://github.com/containerd/containerd/releases/download/v2.4.4/containerd-static-2.4.4-linux-amd64.tar.gz",
		sum: "5524fcfb7c16530df6f1301a721dad58755c1bde9101a636bfa2faaab4ecc7cc",
	}
)

const (
	programs     = "/opt/box"
	GVisorDir    = programs + "/gvisor"
	sharedSocket = "/run/containerd/containerd.sock"
	ownSocket    = "/run/box-containerd/containerd.sock"
	ownConfig    = "/etc/box/containerd.toml"
	service      = "box-containerd.service"
	serviceFile  = "/etc/systemd/system/" + service
	launchers    = "/var/lib/box/launchers"
)

// Socket is where box finds containerd. Once box has its own, it never falls back to another one,
// because that one has other images.
func Socket() string {
	if _, err := os.Stat(ownConfig); err == nil {
		return ownSocket
	}
	return sharedSocket
}

const config = `# Written by box setup. This containerd belongs to box alone.
version = 3
root = "/var/lib/box-containerd"
state = "/run/box-containerd"
disabled_plugins = ["io.containerd.cri.v1.images", "io.containerd.cri.v1.runtime", "io.containerd.grpc.v1.cri"]

[grpc]
  address = "` + ownSocket + `"
`

// Sandboxes go on running while containerd restarts, hence KillMode.
const unit = `# Written by box setup.
[Unit]
Description=containerd for box
After=network.target local-fs.target

[Service]
Type=notify
Environment=PATH=` + programs + `/containerd/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=` + programs + `/containerd/bin/containerd --config ` + ownConfig + `
Delegate=yes
KillMode=process
Restart=always
RestartSec=5
LimitNOFILE=1048576
TasksMax=infinity
OOMScoreAdjust=-999

[Install]
WantedBy=multi-user.target
`

func Run(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("setup takes no options, but got %q", args[0])
	}
	if runtime.GOARCH != "amd64" {
		return errors.New("box only works on x86-64 so far")
	}
	if os.Geteuid() != 0 {
		return errors.New("setup needs root; run it with sudo")
	}
	unlock, err := state.Lock("setup")
	if err != nil {
		return err
	}
	defer unlock()
	if err := iptables(); err != nil {
		return err
	}
	if err := setupGVisor(); err != nil {
		return err
	}
	return setupContainerd()
}

// iptables installs it with the system's own package manager if it is missing.
func iptables() error {
	if _, err := exec.LookPath("iptables"); err == nil {
		return nil
	}
	for _, c := range [][]string{
		{"apt-get", "install", "-y", "iptables"},
		{"dnf", "install", "-y", "iptables-nft"},
		{"yum", "install", "-y", "iptables-nft"},
		{"zypper", "--non-interactive", "install", "iptables"},
		{"pacman", "-S", "--noconfirm", "--needed", "iptables"},
	} {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		fmt.Println("installing iptables with", c[0])
		if c[0] == "apt-get" {
			command("apt-get", "update") // if this fails, the next one says what is wrong
		}
		if err := command(c[0], c[1:]...); err != nil {
			return fmt.Errorf("could not install iptables: %w", err)
		}
		return nil
	}
	return errors.New("iptables is missing; install it with your package manager, then run: box setup")
}

func setupGVisor() error {
	have := gvisorVersion(filepath.Join(GVisorDir, "runsc"))
	if have != "" && !older(have, gvisor.version) {
		fmt.Println("gVisor", have, "is already there")
		return nil
	}
	return gvisor.install("runsc", "gvisor-bin/gvisor_sentry")
}

func gvisorVersion(runsc string) string {
	out, err := exec.Command(runsc, "--version").Output()
	if err != nil {
		return ""
	}
	if m := regexp.MustCompile(`release-(\d{8}\.\d+)`).FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// older compares versions made of numbers and dots.
func older(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return len(x) < len(y)
}

func setupContainerd() error {
	if _, err := os.Stat(ownConfig); err != nil {
		v := containerdVersion(sharedSocket)
		if v != "" && !older(v, "2.0") {
			fmt.Println("using the containerd", v, "that is already running")
			return nil
		}
		if v != "" {
			fmt.Println("the containerd", v, "on this server is too old for box, which needs 2.x. It stays as it is, and box gets its own")
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("no containerd 2.x is running, and without systemd box cannot start one. Start it yourself at " + sharedSocket + ", then run: box setup")
	}
	changed := false
	if now, _ := os.Readlink(ownContainerd.link()); now != filepath.Base(ownContainerd.dir()) {
		if err := ownContainerd.install("bin/containerd", "bin/containerd-shim-runc-v2"); err != nil {
			return err
		}
		changed = true
	}
	for path, text := range map[string]string{ownConfig: config, serviceFile: unit} {
		if b, err := os.ReadFile(path); err == nil && string(b) == text {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return err
		}
		changed = true
	}
	if !changed && containerdVersion(ownSocket) != "" {
		fmt.Println("box's own containerd", ownContainerd.version, "is already running")
		return nil
	}
	for _, c := range [][]string{{"daemon-reload"}, {"enable", service}, {"restart", service}} {
		if err := command("systemctl", c...); err != nil {
			return fmt.Errorf("could not start box's containerd (see also journalctl -u %s): %w", service, err)
		}
	}
	if containerdVersion(ownSocket) == "" {
		return fmt.Errorf("box's containerd does not answer. See: journalctl -u %s", service)
	}
	fmt.Println("box's own containerd", ownContainerd.version, "is running, as", service)
	return nil
}

// containerdVersion is empty if none answers at this socket.
func containerdVersion(socket string) string {
	if _, err := os.Stat(socket); err != nil {
		return ""
	}
	client, err := containerd.New(socket, containerd.WithTimeout(5*time.Second))
	if err != nil {
		return ""
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	v, err := client.Version(ctx)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(v.Version, "v")
}

// command shows what the program printed only if it fails.
func command(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w\n%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
