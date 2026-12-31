// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/history"
	"github.com/DiegoFHG/box/internal/state"
)

func stop(args []string) (int, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return 2, errors.New("use: box stop RUN...")
	}
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	var wg sync.WaitGroup
	errs := make([]error, len(args))
	for i, want := range args {
		wg.Go(func() { errs[i] = stopRun(want) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return 1, err
	}
	return 0, nil
}

func stopRun(want string) error {
	id, err := history.Find(want)
	if err != nil {
		return err
	}
	live, err := history.LiveRuns()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(live, func(r history.LiveRun) bool { return r.ID == id })
	if i < 0 {
		return fmt.Errorf("%s is not running", want)
	}
	if err := state.SignalOwner(id, unix.SIGTERM); err != nil {
		return err
	}
	for range 400 {
		if !state.Alive(id) {
			fmt.Println(want)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s has not stopped after 20 seconds", want)
}
