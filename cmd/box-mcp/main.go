// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Command box-mcp lets AI apps run code in box, over the Model Context Protocol (MCP).
//
// The AI chooses the code and nothing else. Images, limits, network and rules come from a file that only
// root can change, so nothing that an AI reads or writes can loosen them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const usage = `box-mcp lets AI apps run code in box. The app starts it and talks to it over standard input and output.

  box-mcp [--save FOLDER]   serve; --save keeps the files that runs hand back, in a new folder for each run
  box-mcp check             show what an AI may do here, and prepare the images

What the AI may use is set in ` + configPath + `, which only root may be able to change. Without that file:
Python, JavaScript and shell, with the network off, 512 MB, 1 CPU and 30 seconds.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "box-mcp:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	save, check := "", false
	switch {
	case len(args) == 0:
	case len(args) == 1 && args[0] == "check":
		check = true
	case len(args) == 2 && args[0] == "--save" && args[1] != "":
		save = args[1]
	case len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help"):
		fmt.Print(usage)
		return nil
	default:
		return errors.New("unexpected options; try: box-mcp help")
	}
	if os.Geteuid() != 0 {
		return errors.New("needs root to create sandboxes; start it with: sudo -n " + os.Args[0])
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	s := &server{box: filepath.Join(filepath.Dir(self), "box"), runs: map[string]bool{}, sessions: map[string]string{}}
	if _, err := os.Stat(s.box); err != nil {
		return fmt.Errorf("box has to be next to box-mcp: %w", err)
	}
	if s.config, err = readConfig(configPath); err != nil {
		return err
	}
	s.readBuilt()
	if save != "" {
		if s.save, err = newSaver(save); err != nil {
			return fmt.Errorf("--save: %w", err)
		}
	}
	if check {
		return s.check()
	}
	s.slots = make(chan struct{}, s.config.Runs)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	s.ctx = ctx
	err = s.protocol().Run(ctx, &mcp.StdioTransport{})
	stop() // the app is gone, so its runs end too
	s.busy.Wait()
	s.endSessions()
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

type server struct {
	config *config
	built  map[string]string // the images that were built here, and the packages in them
	box    string
	save   *saver
	slots  chan struct{}
	ctx    context.Context
	busy   sync.WaitGroup

	mu       sync.Mutex
	runs     map[string]bool   // those of this app, whose output it may read
	sessions map[string]string // its open sessions, and the image of each; empty while one starts
}

func (s *server) check() error {
	fmt.Print(s.describe(), "\n")
	names := s.config.names()
	var done []string
	for _, n := range names {
		image := s.config.Languages[n].Image
		if slices.Contains(done, image) {
			continue
		}
		done = append(done, image)
		cmd := exec.Command(s.box, append([]string{"run", "--container=false"}, s.config.options("--time", "60s", image, "true")...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s does not run: %w\n%s", image, err, strings.TrimSpace(string(out)))
		}
		fmt.Println("ok      ", image)
	}
	return nil
}

// readBuilt asks box which images were built here, to tell the AI what they contain.
func (s *server) readBuilt() {
	var list []struct{ Name, Packages string }
	out, err := exec.Command(s.box, "images", "--json").Output()
	if err != nil || json.Unmarshal(out, &list) != nil {
		return // whatever is wrong shows when something runs
	}
	s.built = map[string]string{}
	for _, i := range list {
		s.built[i.Name] = i.Packages
	}
}
