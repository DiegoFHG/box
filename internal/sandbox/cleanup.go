// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/network"
	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

// stopSignal is how the image wants to be asked to stop, for example SIGINT for PostgreSQL.
func stopSignal(ctx context.Context, image containerd.Image) syscall.Signal {
	c, err := image.Spec(ctx)
	if err == nil && c.Config.StopSignal != "" {
		name := strings.ToUpper(c.Config.StopSignal)
		if n, err := strconv.Atoi(name); err == nil && n > 0 && n < 65 {
			return syscall.Signal(n)
		}
		if !strings.HasPrefix(name, "SIG") {
			name = "SIG" + name
		}
		if s := unix.SignalNum(name); s != 0 {
			return s
		}
	}
	return syscall.SIGTERM
}

// remove deletes the sandbox, its network and its record. It is safe to repeat.
func remove(ctx context.Context, client *containerd.Client, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var errs []error
	if c, err := client.LoadContainer(ctx, id); err == nil {
		if t, err := c.Task(ctx, nil); err == nil {
			if err := stopTask(ctx, t); err != nil {
				errs = append(errs, err)
			}
		}
		if err := c.Delete(ctx, containerd.WithSnapshotCleanup); err != nil && !errdefs.IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if !errdefs.IsNotFound(err) {
		errs = append(errs, err)
	}
	errs = append(errs, network.Teardown(id))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return errors.Join(os.RemoveAll(filepath.Join(launcherDir, id)), os.RemoveAll(history.UnusedPath(id)), os.RemoveAll(filepath.Join(state.RunsDir, id)))
}

func stopTask(ctx context.Context, t containerd.Task) error {
	if st, err := t.Status(ctx); err == nil && st.Status != containerd.Stopped && st.Status != containerd.Created {
		done, err := t.Wait(ctx)
		if err != nil {
			return err
		}
		if err := t.Kill(ctx, syscall.SIGKILL, containerd.WithKillAll); err != nil && !errdefs.IsNotFound(err) {
			// This also fails if the sandbox ended by itself just now.
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				return fmt.Errorf("kill: %w", err)
			}
		} else {
			select {
			case <-done:
			case <-ctx.Done():
				return errors.New("the sandbox did not stop")
			}
		}
	}
	for try := 0; ; try++ {
		var opts []containerd.ProcessDeleteOpts
		if st, err := t.Status(ctx); err == nil && st.Status == containerd.Created {
			opts = append(opts, containerd.WithProcessKill) // its program never started
		}
		_, err := t.Delete(ctx, opts...)
		if err == nil || errdefs.IsNotFound(err) {
			return nil
		}
		// A sandbox that is just ending by itself can be neither killed nor deleted for a moment.
		if try == 100 || ctx.Err() != nil {
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// reap removes runs whose box process is gone.
func reap(ctx context.Context, client *containerd.Client) error {
	ids := map[string]bool{}
	list, err := client.Containers(ctx)
	if err != nil {
		return err
	}
	for _, c := range list {
		ids[c.ID()] = true
	}
	entries, err := os.ReadDir(state.RunsDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range entries {
		ids[e.Name()] = true
	}
	var errs []error
	for id := range ids {
		if state.RunID.MatchString(id) && !state.Alive(id) {
			errs = append(errs, remove(ctx, client, id), history.Finish(id, protocol.Event{Result: "interrupted: box itself was stopped"}))
		}
	}
	return errors.Join(errs...)
}

func Clean() error {
	if os.Geteuid() != 0 {
		return errors.New("needs root; run it with sudo")
	}
	ctx := namespaces.WithNamespace(context.Background(), namespace)
	client, err := containerd.New(socket(), containerd.WithTimeout(5*time.Second))
	if err != nil {
		return err
	}
	defer client.Close()
	return reap(ctx, client)
}
