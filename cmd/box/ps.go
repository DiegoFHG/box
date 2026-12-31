// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DiegoFHG/box/internal/history"
)

func ps(args []string) (int, error) {
	if len(args) > 0 {
		return 2, errors.New("box ps takes no options; for finished runs use: box trace -l")
	}
	if os.Geteuid() != 0 {
		return 125, errors.New("needs root; run it with sudo")
	}
	live, err := history.LiveRuns()
	if err != nil {
		return 125, err
	}
	fmt.Printf("%-13s %-16s %-26s %-9s %-10s %s\n", "RUN", "NAME", "IMAGE", "PROFILE", "RUNNING", "NETWORK AND PORTS")
	for _, r := range live {
		net := []string{r.Info.Net}
		for _, j := range r.Info.Join {
			net = append(net, "+"+j)
		}
		net = append(net, r.Info.Ports...)
		fmt.Printf("%-13s %-16s %-26s %-9s %-10s %s\n", r.ID, r.Info.Name, history.Printable(r.Info.Image, false), r.Info.Profile,
			time.Since(r.Time).Round(time.Second), strings.Join(net, " "))
	}
	return 0, nil
}
