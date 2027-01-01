// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/setup"
	"github.com/DiegoFHG/box/internal/state"
)

func fileVersion(path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return fmt.Sprintf("%d:%d:%d:%d.%d", st.Dev, st.Ino, st.Size, st.Ctim.Sec, st.Ctim.Nsec), nil
}

// gvisorDir is where gVisor is installed. It follows the link that box setup makes, so that a run
// keeps its version of gVisor when that link changes.
func gvisorDir() string {
	if d := os.Getenv("BOX_GVISOR_DIR"); d != "" {
		return d
	}
	if d, err := filepath.EvalSymlinks(setup.GVisorDir); err == nil {
		return d
	}
	return setup.GVisorDir
}

func socket() string {
	if s := os.Getenv("BOX_CONTAINERD"); s != "" {
		return s
	}
	return setup.Socket()
}

func gvisorVersion() error {
	path := filepath.Join(gvisorDir(), "runsc")
	file, err := fileVersion(path)
	if err != nil {
		return fmt.Errorf("gVisor not found: %w", err)
	}
	// Asking takes a few milliseconds, so remember that this very file was accepted.
	accepted := filepath.Join(state.Dir, "gvisor")
	mark := fmt.Sprintf("%s %d %s", path, oldestGVisor, file)
	if b, err := os.ReadFile(accepted); err == nil && string(b) == mark {
		return nil
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return fmt.Errorf("gVisor at %s does not run: %w", path, err)
	}
	m := regexp.MustCompile(`release-(\d{8})\.`).FindSubmatch(out)
	if m == nil {
		return fmt.Errorf("cannot tell which gVisor release %s is", path)
	}
	if v, _ := strconv.Atoi(string(m[1])); v < oldestGVisor {
		return fmt.Errorf("gVisor release %s has a known escape to the host; install %d or later", m[1], oldestGVisor)
	}
	if os.MkdirAll(state.Dir, 0o711) == nil {
		os.WriteFile(accepted, []byte(mark), 0o600)
	}
	return nil
}

func Check() (int, error) {
	failed := 0
	report := func(what string, err error) {
		if err != nil {
			failed = 1
			fmt.Printf("missing  %s: %v\n", what, err)
		} else {
			fmt.Printf("ok       %s\n", what)
		}
	}
	var root error
	if os.Geteuid() != 0 {
		root = errors.New("run with sudo")
	}
	report("root", root)
	report("gVisor release", gvisorVersion())
	client, err := containerd.New(socket(), containerd.WithTimeout(3*time.Second))
	if err == nil {
		_, err = client.Version(context.Background())
		client.Close()
	}
	report("containerd", err)
	report("iptables", network.Iptables("-S", "FORWARD"))
	if failed != 0 {
		fmt.Println("sudo box setup installs what is missing")
	}
	return failed, nil
}
