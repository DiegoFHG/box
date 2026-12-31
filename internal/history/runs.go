// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package history

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/DiegoFHG/box/internal/protocol"
	"github.com/DiegoFHG/box/internal/state"
)

type LiveRun struct {
	pastRun
	Info protocol.RunInfo
}

func LiveRuns() ([]LiveRun, error) {
	runs, err := Runs()
	if err != nil {
		return nil, err
	}
	var live []LiveRun
	for _, r := range runs {
		if !state.Alive(r.ID) {
			continue
		}
		first, err := FirstEvent(Path(r.ID))
		if err != nil || first.Run == nil {
			continue
		}
		live = append(live, LiveRun{r, *first.Run})
	}
	return live, nil
}

// Find accepts a name or the start of a run's number. Running ones come first.
func Find(want string) (string, error) {
	runs, err := Runs()
	if err != nil {
		return "", err
	}
	if want == "" {
		if len(runs) == 0 {
			return "", errors.New("no runs yet")
		}
		return runs[0].ID, nil
	}
	live, err := LiveRuns()
	if err != nil {
		return "", err
	}
	for _, r := range live {
		if strings.EqualFold(r.Info.Name, want) {
			return r.ID, nil
		}
	}
	var match []string
	for _, r := range runs {
		if strings.HasPrefix(r.ID, want) {
			match = append(match, r.ID)
		}
	}
	switch {
	case len(match) == 1:
		return match[0], nil
	case len(match) > 1:
		return "", fmt.Errorf("%q matches more than one run; see: box trace -l", want)
	}
	for _, r := range runs {
		if first, err := FirstEvent(Path(r.ID)); err == nil && first.Run != nil && first.Run.Name == want {
			return r.ID, nil
		}
	}
	if session, _, ok := cutCommand(want); ok {
		return Find(session)
	}
	return "", fmt.Errorf("no run %q; see: box trace -l", want)
}

var commandNumber = regexp.MustCompile(`^(.+)-([1-9][0-9]*)$`)

// cutCommand splits the number of a command in a session, such as 3f0c12ab44de-2.
func cutCommand(s string) (session, n string, ok bool) {
	m := commandNumber.FindStringSubmatch(s)
	if m == nil {
		return s, "", false
	}
	return m[1], m[2], true
}

// FindLog finds the saved output of a run, or of one command in a session.
func FindLog(want string) (id, path string, err error) {
	if id, err = Find(want); err != nil {
		return "", "", err
	}
	if session, n, ok := cutCommand(want); ok {
		if of, err := Find(session); err == nil && of == id {
			return id, LogPath(id + "-" + n), nil
		}
	}
	return id, LogPath(id), nil
}

type pastRun struct {
	ID   string
	Time time.Time
	size int64
}

// Runs lists histories, newest first.
func Runs() ([]pastRun, error) {
	entries, err := os.ReadDir(historyDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var runs []pastRun
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if !ok || !state.RunID.MatchString(id) {
			continue
		}
		first, err := FirstEvent(Path(id))
		st, err2 := e.Info()
		if err2 != nil {
			continue
		}
		t := st.ModTime()
		if err == nil {
			t = time.Unix(0, first.Time)
		}
		runs = append(runs, pastRun{id, t, st.Size()})
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].Time.After(runs[j].Time) })
	return runs, nil
}
