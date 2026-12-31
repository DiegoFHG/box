// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Command box-helper is the small program that box carries inside itself. On the server it is the watcher and
// the guard of a run, each without privileges; inside a ready sandbox it waits for the command, and
// inside a session it runs them.
package main

import (
	"errors"
	"fmt"
	"os"
)

func main() {
	err := errors.New("box starts this program by itself")
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "watch":
			err = watch(os.Args[2:])
		case "guard":
			err = runGuard()
		case "inside":
			err = waitInside()
		case "session":
			err = runSession()
		case "now":
			err = startNow(os.Args[2:])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "box:", err)
		os.Exit(125)
	}
}
