// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// Command box runs untrusted functions and container images in a gVisor sandbox.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/DiegoFHG/box/internal/options"
	"github.com/DiegoFHG/box/internal/sandbox"
	"github.com/DiegoFHG/box/internal/secrets"
	"github.com/DiegoFHG/box/internal/setup"
)

// version is filled in by build.sh.
var version = "unknown"

const usage = `box runs container images in a gVisor sandbox. Nothing is reachable unless you allow it.

  box run [options] IMAGE [COMMAND...]
  box ps          what is running now
  box logs [-f] RUN     output of a background run; -f follows it
  box stop RUN...       ask runs to stop, and kill them after 10 seconds
  box ready [-n N] [options] IMAGE
                  keep N sandboxes started, so that box run with the same options
                  begins at once. Without IMAGE, list them. --stop ends them all
  box build --name NAME [options] FOLDER
                  make an image from the FOLDER/box.yaml; see below
  box images      list the images that were built here. box images remove NAME
  box secret ...        keys that code can use without seeing them; see below
  box session ...       a sandbox that stays, for one command after another; see below
  box trace [RUN] what a run did: programs, network, lookups. Follows it while it
                  runs. Without RUN, the latest one. -l lists runs, --json for scripts
  box setup       install or update what box needs: gVisor, and containerd if there is none
  box version     which version of box this is
  box check       show whether this server has what box needs
  box clean       remove anything left behind by interrupted runs

A run is a function unless you say --container: it works from read-only copies, sees no file
of this server, is nobody, writes only to /tmp, and gets 512 MB, 1 CPU and 10 seconds.

A session keeps its files between commands, and its variables with --keep:
  box session start [--idle 15m] [options] IMAGE    --time is for each command
  box session run [--json] [--keep] [--code FOLDER] [--out FOLDER] [--time DURATION]
                  [-i] [-e NAME=VALUE] [-w DIR] SESSION COMMAND...
                  starts in /work, where --code puts its files. --keep runs a Python or Node.js
                  file in an interpreter that stays
  box session copy [--name NAME] SESSION            start another one from its state now
  box session save SESSION NAME, box session start --from NAME, box session saved,
  box session forget NAME                           the same with a copy on disk
  box session stop SESSION

A secret is a key for an API, which box adds to requests outside the sandbox. Code gets a stand-in for it:
  box secret add NAME HOST...       reads the key from standard input. NAME is also the variable inside, and
                                    only these hosts ever get the key, over https. It replaces an older one
                  --header NAME     put it into this header only, not the usual ones such as Authorization
                  --query NAME      or into this parameter of the URL; --path: or anywhere in the URL's path
                  It also takes several NAME=VALUE lines, or a JSON or PEM file: ... < key.json. Secret parts
                  are found by their names, and used the way each request shows: sent, traded or signed
  box secret, box secret remove NAME

A box.yaml lists what goes into an image; only from is needed. Then: box run NAME
  from: python:3.13-slim          system: [ffmpeg]          python: [pandas]   (or requirements.txt)
  node: [lodash]                  copy: ./app               run: [commands]
  env: {NAME: value}              workdir: /app             command: python3 main.py
Every step runs in a sandbox, as root inside it only. Packages come from the official places, and the
exact versions go to box.lock. The commands under run have no network unless you allow it. Options for build:
  -f FILE                   another file than box.yaml
  --update                  look for newer versions than those in box.lock
  --tar FILE                also save the image to a file, for docker load
  --memory, --cpus, --pids, --time, --net, --allow-net, --block-net, --dns, -e, --policy
                            as for run, for each step: 4 GB, 2 CPUs and 15 minutes unless you say so

Options for run:
  --code FOLDER             copy this folder to /code and start there
  --json                    print one JSON object when it ends: why it ended, its output (shortened
                            if long), time, memory, and what was blocked
  --work                    start in /work, a writable folder with a copy of the code
  --out FOLDER              as --work, and save what is in /work/out at the end to this empty folder
  --snapshot                load the function once and start each run from there, at the
                            point where it first waits for its input
  -i, -t, -it               keep input open, use a terminal
  -d                        run in the background and print the run's number
  --name NAME               a name to use instead of the number
  -p [IP:]PORT:PORT         let others connect: port on this server, port inside
  --join NETWORK            reach the other sandboxes that join it, by their --name
  -v FOLDER:PATH[:rw]       share a folder of this server, read-only without :rw
  --policy FILE             defaults for these options (else /etc/box/policy.yaml)
  --container               run an ordinary container instead: it may write files, and take
                            -p, --join, -v, --disk and --user
  --user USER[:GROUP]       with --container, the user to run as. Never root: images made for
                            root run as nobody
  --strict                  with --container, for code you actively distrust: non-root, read-only,
                            no capabilities, 512 MB, 1 CPU, 10 seconds
  --net off|internet        off is the default; internet reaches public addresses only
  --allow-net HOST:PORT     reach only this destination (repeatable)
  --secret NAME             let the code use this key, and reach its hosts (repeatable)
  --block-net CIDR          extra addresses to block (repeatable)
  --dns IP[:PORT]           public resolver to ask (default 1.1.1.1)
  -e NAME=VALUE             environment variable (repeatable)
  -w DIR                    working directory
  --entrypoint PROGRAM      replace the image's entrypoint
  --memory, --disk SIZE     for example 512m or 2g
  --cpus N  --pids N        processor and host process limits
  --time DURATION           for example 30s, or 0 for no limit
  --allow RULE              do not kill for ptrace, lost-events or launch-rate
  --only-program PATH       kill if any other program is launched (repeatable)
  --image-memory            keep Alpine's own memory handling, which is slower here
  --trace-files             also record every file opened (slower)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var code int
	var err error
	switch os.Args[1] {
	case "run":
		var o *options.Options
		if o, err = options.Parse(os.Args[2:]); err == nil && o.Detached {
			code, err = sandbox.Detach(o, os.Args[2:])
		} else if err == nil {
			if o.JSON {
				code, err = sandbox.RunJSON(o)
			} else {
				code, err = sandbox.RunAny(o)
			}
		} else if errors.Is(err, flag.ErrHelp) {
			fmt.Print(usage)
			return
		} else {
			code = 2
		}
	case "background": // started by detach
		unix.CloseOnExec(sandbox.ReadyFD)
		var o *options.Options
		if o, err = options.Parse(os.Args[2:]); err == nil {
			code, err = sandbox.Run(o)
		}
	case "build":
		code, err = sandbox.Build(os.Args[2:])
	case "secret", "secrets":
		code, err = sandbox.Secret(os.Args[2:])
	case "gateway": // started by a run with secrets
		err = secrets.Serve()
	case "images":
		code, err = sandbox.Images(os.Args[2:])
	case "session":
		if len(os.Args) > 2 && os.Args[2] == "stop" {
			code, err = stop(os.Args[3:])
		} else {
			code, err = sandbox.Session(os.Args[2:])
		}
	case "session-background": // started by box session start
		unix.CloseOnExec(sandbox.ReadyFD)
		var o *options.Options
		if o, err = sandbox.SessionOptions(os.Args[2:]); err == nil {
			code, err = sandbox.Run(o)
		}
	case "hold": // started by ready
		unix.CloseOnExec(sandbox.ReadyFD)
		var o *options.Options
		if o, err = options.Parse(os.Args[2:]); err == nil {
			o.Held = true
			code, err = sandbox.Run(o)
		}
	case "ready":
		code, err = sandbox.Ready(os.Args[2:])
	case "ps":
		code, err = ps(os.Args[2:])
	case "logs":
		code, err = logs(os.Args[2:])
	case "stop":
		code, err = stop(os.Args[2:])
	case "trace":
		code, err = trace(os.Args[2:])
	case "setup":
		if err = setup.Run(os.Args[2:]); err == nil {
			code, err = sandbox.Check()
		}
	case "version", "--version":
		fmt.Println("box", version)
		return
	case "check":
		code, err = sandbox.Check()
	case "clean":
		err = sandbox.Clean()
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	default:
		err, code = fmt.Errorf("unknown command %q; try: box help", os.Args[1]), 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "box:", err)
		if code == 0 {
			code = 125
		}
	}
	os.Exit(code)
}
