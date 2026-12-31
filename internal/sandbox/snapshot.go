// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/state"
)

// With --snapshot, a function is started once without input. When it first waits for its input, it has
// loaded whatever it needs, and gVisor saves its memory to disk. Each run then begins from that point.
//
// The copy is made before the function has seen any input, and only runs with the same image, code,
// command, variables and options use it. So nothing passes from one input to another.

const (
	snapshotsDir  = "/var/lib/box/snapshots"
	snapshotAge   = 24 * time.Hour
	loadTime      = time.Minute
	snapshotSpace = 5 << 30
	settle        = 50 * time.Millisecond // for what else the program still starts when it begins to wait
)

var snapshotName = regexp.MustCompile(`^([0-9a-f]{32})-(\d+)$`)

// useSnapshot finds the saved copy for this run, or makes it.
func useSnapshot(o *options.Options, image containerd.Image) error {
	key, err := snapshotKey(o, image)
	if err != nil {
		return err
	}
	if o.Restore = findSnapshot(key); o.Restore != "" {
		return nil
	}
	unlock, err := state.Lock("snapshot-" + key[:2] + ".lock") // the same function is loaded once, others can go on
	if err != nil {
		return err
	}
	defer unlock()
	if o.Restore = findSnapshot(key); o.Restore != "" {
		return nil
	}
	fmt.Fprintln(os.Stderr, "box: loading the function once, to start from there")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(snapshotsDir, "new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	first := *o
	first.Save, first.Held, first.Detached, first.Stdin, first.Name = dir, false, false, false, ""
	first.Time = loadTime
	if code, err := Run(&first); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("the function did not load (exit code %d)", code)
	}
	path := filepath.Join(snapshotsDir, fmt.Sprintf("%s-%d", key, time.Now().Unix()))
	if err := os.Rename(dir, path); err != nil {
		return err
	}
	o.Restore = path
	trimSnapshots(path)
	return nil
}

// trimSnapshots removes the oldest copies when all of them together take too much space.
func trimSnapshots(keep string) {
	type saved struct {
		path string
		made int64
		size int64
	}
	var all []saved
	entries, _ := os.ReadDir(snapshotsDir)
	for _, e := range entries {
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		s := saved{path: filepath.Join(snapshotsDir, e.Name())}
		s.made, _ = strconv.ParseInt(m[2], 10, 64)
		files, _ := os.ReadDir(s.path)
		for _, f := range files {
			if i, err := f.Info(); err == nil {
				s.size += i.Size()
			}
		}
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b saved) int { return cmp.Compare(b.made, a.made) })
	total := int64(0)
	for _, s := range all {
		if total += s.size; total > snapshotSpace && s.path != keep {
			os.RemoveAll(s.path)
		}
	}
}

func snapshotKey(o *options.Options, image containerd.Image) (string, error) {
	key, err := readyKey(o) // includes the command and the variables
	if err != nil {
		return "", err
	}
	// A saved copy also depends on the processor.
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return "", err
	}
	kind := regexp.MustCompile(`(?m)^(model name|stepping|microcode|flags)\s*:.*$`).FindAllString(string(cpu), 4)
	b, err := json.Marshal([]any{key, image.Target().Digest, kind})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16]), nil
}

// findSnapshot also removes copies that are too old for new runs. Runs that are starting from one still can.
func findSnapshot(key string) string {
	entries, _ := os.ReadDir(snapshotsDir)
	found := ""
	for _, e := range entries {
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil {
			if i, err := e.Info(); err == nil && time.Since(i.ModTime()) > time.Hour {
				os.RemoveAll(filepath.Join(snapshotsDir, e.Name())) // left by a box that was stopped
			}
			continue
		}
		made, _ := strconv.ParseInt(m[2], 10, 64)
		switch age := time.Since(time.Unix(made, 0)); {
		case age > snapshotAge+time.Hour || age < -time.Hour:
			os.RemoveAll(filepath.Join(snapshotsDir, e.Name()))
		case m[1] == key && age <= snapshotAge:
			found = filepath.Join(snapshotsDir, e.Name()) // names sort by age, so the newest wins
		}
	}
	return found
}

// saveSandbox writes the memory of a running sandbox to disk, which also ends it.
func saveSandbox(ctx context.Context, id, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, loadTime)
	defer cancel()
	out, err := exec.CommandContext(ctx, filepath.Join(launcherDir, id), "--root", filepath.Join("/run/containerd/runc", namespace),
		"checkpoint", "--image-path", dir, id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("save the function: %w: %s", err, lastLine(string(out)))
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// withFreshLibrary keeps copies from sharing OpenSSL's random numbers; see internal/parts/src/fresh.c. It is added to
// whatever is loaded first already.
func withFreshLibrary(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	const path = partsInside + "/fresh.so"
	for i, e := range s.Process.Env {
		if have, ok := strings.CutPrefix(e, "LD_PRELOAD="); ok && have != "" {
			s.Process.Env[i] = e + ":" + path
			return nil
		}
	}
	s.Process.Env = append(s.Process.Env, "LD_PRELOAD="+path)
	return nil
}

// startFrom makes the launcher continue from a saved copy where containerd asks for a start.
func startFrom(dir string) string {
	return fmt.Sprintf(`for a; do
	shift
	[ "$a" = start ] && set -- "$@" restore --detach --image-path '%s' || set -- "$@" "$a"
done
`, dir)
}

var errNoInput = errors.New("the function ended without waiting for input, so there is nothing to save. " +
	"--snapshot is for functions that read their input from standard input after loading")

func snapshotTime(path string) string {
	if m := snapshotName.FindStringSubmatch(filepath.Base(path)); m != nil {
		made, _ := strconv.ParseInt(m[2], 10, 64)
		return time.Unix(made, 0).Format("2006-01-02 15:04:05")
	}
	return ""
}

// whenLoaded passes on the watcher's word that the function is waiting for its input.
func whenLoaded(pipe *os.File) <-chan bool {
	c := make(chan bool, 1)
	go func() {
		n, _ := pipe.Read(make([]byte, 1))
		if n == 1 {
			time.Sleep(settle)
		}
		c <- n == 1
	}()
	return c
}

// endless is an input that never comes.
type endless struct{ closed chan struct{} }

func (e endless) Read([]byte) (int, error) { <-e.closed; return 0, io.EOF }
