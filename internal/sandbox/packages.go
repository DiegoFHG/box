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
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/packages"
	"github.com/DiegoFHG/box/internal/state"
)

// Packages run code of their own while they are installed. So that happens in a sandbox like any other: as
// nobody, with nothing of this server, and with a network that reaches only the place they come from. What it leaves in
// one folder comes back the way --out works, and is packed into a read-only image, like the code of a function.

// These come before the options of whoever asks, so those win.
var installDefaults = []string{"--container=false", "--memory", "2g", "--cpus", "2", "--pids", "512", "--time", "15m"}

var sources = map[string][]string{
	"pip": {"pypi.org:443", "files.pythonhosted.org:443"},
	"npm": {"registry.npmjs.org:443"},
}

// The compiled files do not depend on times, which an image does not keep.
const pipScript = `import subprocess, sys
to = '/work/out/python'
code = subprocess.run([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', '--disable-pip-version-check', '--no-input', '--no-compile',
    '--progress-bar', 'off', '--target', to, *sys.argv[1:]]).returncode
if code == 0:
    subprocess.run([sys.executable, '-m', 'compileall', '-qq', '--invalidation-mode', 'unchecked-hash', '-s', to, '-p', '/packages/python', to],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
sys.exit(code)`

var installCommands = map[string][]string{
	"pip": {"python3", "-c", pipScript},
	"npm": {"npm", "install", "--prefix", "/work/out/node", "--no-audit", "--no-fund", "--no-update-notifier", "--"},
}

const packagesUsage = "use: box packages, box packages add --name NAME [options] IMAGE PACKAGE..., or box packages remove NAME"

// Packages is "box packages".
func Packages(args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		return 0, listPackages()
	case args[0] == "add":
		return addPackages(args[1:])
	case args[0] == "remove" && len(args) == 2:
		unlock, err := state.Lock("packages.lock")
		if err != nil {
			return 125, err
		}
		defer unlock()
		if err := packages.Remove(args[1]); err != nil {
			return 1, err
		}
		return 0, nil
	}
	return 2, errors.New(packagesUsage)
}

func addPackages(args []string) (int, error) {
	o, err := options.Parse(append(slices.Clone(installDefaults), args...))
	if err != nil {
		return 2, err
	}
	if o.Name == "" || len(o.Args) == 0 {
		return 2, errors.New(packagesUsage)
	}
	if o.Container || o.Code != "" || o.Out != "" || o.JSON || o.Work || o.Snapshot || o.Stdin || o.TTY || o.Detached || o.Workdir != "" || o.Entrypoint != "" || o.Packages != "" {
		return 2, errors.New("box packages add takes only the options for limits, network and variables")
	}
	list, err := packages.Full(o.Args, packages.InstallerOf(o.Image))
	if err != nil {
		return 2, err
	}
	name := o.Name
	o.Name, o.Programs = "", nil // the list of allowed programs is for what uses the packages
	by := map[string][]string{}
	for _, p := range list {
		kind, p, _ := strings.Cut(p, ":")
		by[kind] = append(by[kind], p)
	}
	if o.Net != "internet" {
		o.Net = "list"
		for kind := range by {
			for _, s := range sources[kind] {
				if err := o.AllowAlso(s); err != nil {
					return 125, err
				}
			}
		}
	}
	unlock, err := state.Lock("packages.lock")
	if err != nil {
		return 125, err
	}
	defer unlock()
	if err := os.MkdirAll(packages.Dir, 0o700); err != nil {
		return 125, err
	}
	old, _ := filepath.Glob(filepath.Join(packages.Dir, ".new-*")) // left by a box that was stopped
	for _, p := range old {
		os.RemoveAll(p)
	}
	dir, err := os.MkdirTemp(packages.Dir, ".new-")
	if err != nil {
		return 125, err
	}
	defer os.RemoveAll(dir)
	set := &packages.Set{Name: name, Image: o.Image, Packages: list, Time: time.Now()}
	for _, kind := range packages.Installers {
		if by[kind] == nil {
			continue
		}
		run := *o
		run.Install, run.Work = true, true
		run.Out = filepath.Join(dir, kind)
		if err := os.Mkdir(run.Out, 0o700); err != nil {
			return 125, err
		}
		command := installCommands[kind]
		run.Entrypoint, run.Args = command[0], append(slices.Clone(command[1:]), by[kind]...)
		run.Capture[0] = os.Stderr
		code, err := Run(&run)
		if err != nil {
			return 125, err
		}
		if code != 0 {
			hint := ""
			if code == 137 {
				hint = "; give it more with --memory, for example 4g"
			}
			return 1, fmt.Errorf("%s could not install the packages (exit code %d)%s. What it tried: box trace %s", kind, code, hint, run.ID)
		}
		if set.Digest != "" && set.Digest != run.Digest {
			return 125, errors.New("the image changed in between; try again")
		}
		set.Digest = run.Digest
	}
	// Each installer has made one folder, python or node.
	all := filepath.Join(dir, "all")
	if err := os.Mkdir(all, 0o700); err != nil {
		return 125, err
	}
	for kind, folder := range map[string]string{"pip": "python", "npm": "node"} {
		if by[kind] == nil {
			continue
		}
		from := filepath.Join(dir, kind, folder)
		if st, err := os.Lstat(from); err != nil || !st.IsDir() {
			return 1, fmt.Errorf("%s installed nothing", kind)
		}
		if err := os.Rename(from, filepath.Join(all, folder)); err != nil {
			return 125, err
		}
	}
	file, sum, err := packFolder(all, dir)
	if err != nil {
		return 125, err
	}
	set.File = sum
	if err := os.Rename(file, set.Path()); err != nil {
		return 125, err
	}
	if err := set.Save(); err != nil {
		return 125, err
	}
	fmt.Printf("%s is ready for: box run --packages %s %s\n", name, name, history.Printable(o.Image, false))
	return 0, nil
}

func listPackages() error {
	all, err := packages.List()
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Println("none installed; for example: box packages add --name data python:3.13-slim pandas")
		return nil
	}
	fmt.Printf("%-20s %-26s %-18s %-8s %s\n", "NAME", "IMAGE", "INSTALLED", "SIZE", "PACKAGES")
	for _, s := range all {
		size := int64(0)
		if st, err := os.Stat(s.Path()); err == nil {
			size = st.Size()
		}
		fmt.Printf("%-20s %-26s %-18s %-8s %s\n", s.Name, history.Printable(s.Image, false), s.Time.Local().Format("2006-01-02 15:04"), fmt.Sprintf("%d MB", (size+1<<19)>>20),
			history.Printable(strings.Join(s.Packages, " "), false))
	}
	return nil
}

// usePackages finds the set of --packages.
func usePackages(o *options.Options) error {
	if o.Packages == "" || o.PackagesFile != "" {
		return nil
	}
	s, err := packages.Load(o.Packages)
	if err != nil {
		return err
	}
	if s.Image != o.Image {
		return fmt.Errorf("the package set %q is for %s, not for %s", s.Name, s.Image, o.Image)
	}
	o.PackagesFile, o.PackagesFor = s.Path(), s.Digest
	return nil
}

func checkPackages(o *options.Options, image containerd.Image) error {
	if o.PackagesFile != "" && o.PackagesFor != image.Target().Digest.String() {
		return fmt.Errorf("the image %s is newer than the package set %q; install it again with: box packages add", o.Image, o.Packages)
	}
	return nil
}

// withPackages tells Python and the shell where they are. Node.js finds them through /node_modules.
func withPackages(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	add := func(name, value string, first bool) {
		for i, e := range s.Process.Env {
			if have, ok := strings.CutPrefix(e, name+"="); ok && have != "" {
				if first {
					s.Process.Env[i] = name + "=" + value + ":" + have
				} else {
					s.Process.Env[i] = e + ":" + value
				}
				return
			}
		}
		s.Process.Env = append(s.Process.Env, name+"="+value)
	}
	add("PYTHONPATH", packages.Inside+"/python", true)
	add("PATH", packages.Inside+"/python/bin:"+packages.Inside+"/node/node_modules/.bin", false)
	return nil
}
