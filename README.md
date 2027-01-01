# box (working name)

Runs untrusted code inside gVisor, quickly and closed off from the server. No virtual machine, no daemon. It runs functions by default, and ordinary containers when you ask for them. It runs one sandbox per command; deciding what runs where and when is left to other tools.

**Experimental.** Nobody outside the project has reviewed its security yet. Do not rely on it alone for hostile code.

## Install
    curl -fsSL https://github.com/DiegoFHG/box/releases/latest/download/install.sh | sudo sh
    sudo box run alpine:3.22 echo hello

It needs Linux on x86-64 with systemd, such as a cloud server with a current Ubuntu or Debian. Run the same command again to update.

What it does, so that you need not guess:
- It puts `box` and `box-mcp` in `/usr/local/bin`, after checking them against the checksum in the script.
- It then runs `box setup`, which downloads gVisor from its makers and checks it too. gVisor goes to `/opt/box`. One that is already there and newer stays.
- If a containerd 2.x is running, for example the one of a current Docker, box uses that. Otherwise box gets a containerd of its own, as the service `box-containerd`, and leaves any older one alone.
- It installs `iptables` with the system's package manager if that is missing.

Sandboxes that run during an update go on with the version of gVisor they started with.

To read the script first, download it instead of passing it to `sh`. For one exact version, take `install.sh` from that version on the [releases page](https://github.com/DiegoFHG/box/releases).

**By hand.** `./build.sh` builds box with Go and installs it, and `sudo box setup` does the rest. To provide everything yourself, skip `box setup`: box needs root, `iptables` with NFLOG support (standard in most kernels), containerd 2.x at `/run/containerd/containerd.sock` (or set `BOX_CONTAINERD`), and gVisor release 20261130 or later in `/opt/box/gvisor` (or set `BOX_GVISOR_DIR`). `box check` shows what is missing. box carries a small helper program inside itself and puts it in `/var/lib/box/helper`.

**Remove it.** End what is still running with `box stop` and `box ready --stop` first. This also deletes your images, histories and [secrets](#secrets):

    sudo systemctl disable --now box-containerd      # only if box has its own
    sudo rm -rf /opt/box /var/lib/box /var/lib/box-containerd /etc/box /etc/systemd/system/box-containerd.service
    sudo rm -rf /usr/local/bin/box /usr/local/bin/box-mcp /usr/local/share/doc/box

## Functions
    box run --code ./my-function python:3.13-slim python3 app.py
    echo '{"name":"Ana"}' | box run -i --code ./my-function node:22-slim node index.js
    box run --net internet --code ./my-function python:3.13-slim python3 app.py
    box run --allow-net api.example.com:443 --code ./my-function python:3.13-slim python3 app.py

- `--code` copies the folder to `/code`, read-only, and starts there. Links that lead out of the folder lead nowhere. Everything in it can be read by the function, whatever the permissions on the server.
- The image and the code are packed into read-only files that only gVisor reads. No process on the server opens files for the sandbox, and none of the server's folders is visible.
- The first run of an image prepares it, which takes a few seconds and as much disk space as the unpacked image (`/var/lib/box/packed`). It is removed when an image is prepared after the original was deleted from containerd. Copies of code are kept for a day in `/var/lib/box/code`.
- A function runs as nobody, without privileges (and so does gVisor itself on the server), and writes only to `/tmp` (256 MB, in memory), and to `/work` if you ask for it. It gets 512 MB, 1 CPU, 256 processes and 10 seconds. With `-t` there is no time limit.
- If gVisor itself asks Linux for something it never should, Linux stops it at once. box reports that as `killed by rule gvisor`. It is a sign of an attack on gVisor, or of a bug in it. Linux never saves the sandbox's memory when that happens, also on servers that collect crash dumps.

## Results for programs and AIs
    mkdir results
    box run --json --out ./results --code ./my-code python:3.13-slim python3 app.py

`--json` prints one JSON object when the run ends, and nothing else on standard output. This one is spread over several lines to be readable:

```json
{"run": "9b87edced6ff", "ended": "finished", "exit_code": 0, "message": "finished, exit code 0",
 "stdout": "done\n", "stderr": "", "seconds": 0.033, "peak_memory_mb": 9, "network": "off",
 "files": [{"name": "result.csv", "bytes": 120}]}
```

- `ended` says why: `finished`, `timeout`, `memory`, `killed_by_rule`, `stopped` (somebody asked), `not_started` (for example, no such program) or `box_failed`. `exit_code` is null unless it is `finished`. The exit code of `box` itself is the same as without `--json`.
- Of long output you get the first and last 10 KB, and the same of errors. `output_cut` then gives the real sizes, and `box logs RUN` shows the latest 8 to 16 MB. That copy goes away with the run's history.
- `blocked` lists names and addresses that the network rules refused, so that an AI need not try them again. With the network off, no lookup gets far enough to be listed; `network` says `off`.
- `peak_memory_mb` includes gVisor's own memory. It is left out where Linux does not report it.
- The `launch-rate` rule only adds a line to `warnings`, because harmless scripts can start many programs in a second. If a policy file has a `kill` list, that list counts.
- Mistakes in the command line itself are not JSON: they go to standard error, with exit code 2.
- Everything in `stdout`, `stderr`, `blocked` and `files` can be made up by the program. Treat it as untrusted, also when an AI reads it.

**A writable folder.** With `--work`, the function starts in `/work` (256 MB, in memory), which holds a copy of the code. The original does not change. `/tmp` and `/work` count towards the memory limit.

**Files handed back.** `--out FOLDER` does the same, and saves what is in `/work/out` at the end to that folder on the server, which must exist and be empty.
- Only ordinary files arrive, at most 1000 and 256 MB, never links or special rights. They belong to the owner of the folder.
- Nothing is shared: the files are sent at the end of the output. So a run that is killed or runs out of time hands back none.
- Programs left in the background end with the main one, as always, before the files are read.
- Treat the files as untrusted.

For faster starts, give `box ready` the same options, except `--out`: `box ready -n 3 --json --work --code ./my-code python:3.13-slim`. `--work` and `--out` cannot be combined with `--snapshot`.

## Sessions

A session is a sandbox that stays, for commands that build on each other. It keeps its files, the programs it left running, and with `--keep` also the variables of Python and Node.js. Everything else is as for a function: nobody, no shared folders, network off, and the same limits and rules.

    box session start --name work python:3.13-slim
    box session run --keep --code ./step1 work python3 main.py       # puts the folder's files in /work and runs one
    box session run --keep --code ./step2 work python3 main.py       # still has step 1's variables
    box session run work ls -la                                      # any other command, as a new process
    box session stop work

- **Limits.** `--time` is for each command, 10 seconds by default. A session ends after 15 minutes without a command (`--idle`). Memory, processors and processes are shared by all that runs in it. Commands given at the same time take turns.
- **`box session run`** takes `--json`, `--time`, `--code`, `--out`, `-i`, `-e` and `-w`. `--out` hands back the files in `/work/out` that are new or changed since the command began.
- **`--keep`** runs a Python or JavaScript file in an interpreter that stays. Errors and `exit` leave the variables there. So does running out of time, if the program stops when interrupted. An endless loop in JavaScript cannot be interrupted, so that costs the variables, but not the files. The result says `kept` or `lost`. JavaScript may use `import` and wait at the top level, and may declare the same name again.
- **Copies.** `box session copy work` starts another session from exactly where this one is, with its variables, files and programs, in about 0.1 seconds. `box session save work NAME` keeps a copy on disk, for `box session start --from NAME`. It holds all of the session's memory, so also any secret in it. It works with the same version of box, gVisor and the image, on the same kind of processor. `box session saved` lists them and `box session forget NAME` removes one.
- **What a copy repeats.** Copies continue with the same random numbers where a program made its own, as with `--snapshot`. OpenSSL is taken care of.
- **What ends it.** A broken rule ends the whole session. Code can also end its own session on purpose, but not another one. `box trace` shows every command and program of a session.

## Building images

box makes images from a short list, without Docker and without a registry. Put a `box.yaml` in your project. Only `from` is needed:

```yaml
from: python:3.13-slim          # from a registry, or one that you built here
system: [ffmpeg]                # packages of Debian, Ubuntu or Alpine
python: [pandas, matplotlib]    # or a file: requirements.txt
node: [lodash]                  # for images with npm
copy: ./app                     # goes to /app, where programs then start; or {./app: /srv/app}
run:                            # commands, after everything above
  - python3 prepare.py
env: {MODE: fast}
command: python3 main.py
```

    box build --name data .
    box run data                    # its command, or: box run data python3 other.py
    box images                      # what was built here; box images remove NAME

- **Where it runs.** Each step has a sandbox of its own, because packages and commands run code while an image is made. The step is root in there, which system packages need. That root exists only inside: on the server the sandbox is nobody, as always, and has no file of it. In `box run`, programs are never root.
- **What it can reach.** Packages come from the official places: Debian, Ubuntu and Alpine for `system`, PyPI for `python`, npm for `node`. The commands under `run` have no network. `--allow-net HOST:PORT` adds a place, for example your own index: `--allow-net pypi.example.com:443 -e PIP_INDEX_URL=https://pypi.example.com/simple`. Values given with `-e` do not stay in the image; those under `env` do.
- **Exact versions.** The first build writes `box.lock`, with the version of every package, and for Python and npm the checksum of its file. Keep it with your code. Later builds install the same or fail; they never take something else silently. `box build --update` looks for newer versions. Debian, Ubuntu and Alpine remove old versions from their sites, so `system` packages need that from time to time.
- **Speed.** Each step is kept, and runs again only if it, or something before it, has changed.
- **Limits.** 4 GB, 2 CPUs and 15 minutes for each step. What a step writes counts as memory, so very large packages need more, such as `--memory 12g`.
- **Elsewhere.** `--tar data.tar` also saves the image for `docker load -i data.tar`. It is an ordinary image.
- **What this does not do.** Packages are still somebody else's code, and end up next to yours. A bad one cannot harm the server, but it can change what your image does. `box.yaml` can ask for no more network, limits or folders; that takes an option on the command line. Files named `.git` are left out of `copy`, all others are taken.

A name of an image that you built wins over the same name in a registry.

## Secrets
Code often needs a key for an API, and code that has a key can give it away. With a secret, the code never has it:

    sudo box secret add EXAMPLE_API_KEY api.example.com        # asks for the key, or reads it from a file: ... < key.txt
    sudo box run --secret EXAMPLE_API_KEY --code ./my-code python:3.13-slim python3 app.py

Inside, the variable `EXAMPLE_API_KEY` holds a stand-in: random text, new for each run. The code uses it like the real key, with any ordinary library. Requests to `api.example.com` go through a small process outside the sandbox, which puts the key in place of the stand-in and sends them on. A stand-in is worth nothing anywhere else.

**Give it whatever you have.** box takes a key as it is, and does not ask which company it is from:

| You give | The code gets |
|---|---|
| a key, or a private key (PEM) | a stand-in, in the variable with the name of the secret |
| `NAME=VALUE` lines, as in an `.env` file or `~/.aws/credentials` | the same variables, with stand-ins for the secret ones |
| a JSON file, such as one for a service account | the same file with stand-ins, and its place in the variable with the name of the secret |

Secret parts are found by their names, which have KEY, SECRET, TOKEN, PASS, CREDENTIAL or PRIVATE in them. Everything else is shown to the code, and `box secret add` lists what it found, so have a look at that.

    aws configure export-credentials --format env | sudo box secret add STORAGE my-bucket.s3.eu-west-1.amazonaws.com
    sudo box secret add GOOGLE_APPLICATION_CREDENTIALS storage.googleapis.com < service-account.json

**How a request uses a key** is seen from the request. There are three standard ways, and the libraries inside work unchanged:
- **The key is sent.** The stand-in is replaced in the headers where keys usually go: `Authorization` (also with a name and password), `X-Api-Key`, `Api-Key`, `X-Goog-Api-Key`, `X-Auth-Token`, `X-Auth-Key` and `Private-Token`. For an API that wants it elsewhere, say so when you add it: `--header NAME`, `--query NAME` for a parameter of the URL, or `--path`. It is never replaced in other places, such as the text of a message, because code could then publish the key through the API itself. `box trace` says when a stand-in was in the wrong place.
- **The key is traded for a token** that lasts an hour or so (OAuth 2). box puts the real key into the trade, and the code gets a stand-in for the token too. If the trade happens at another host, add that host as well, unless the file names it.
- **The key signs.** box signs again with the real one: whole requests (AWS Signature Version 4, which many storage services use), or a signed claim (JWT). For the first, the names must be like `X_ACCESS_KEY_ID` and `X_SECRET_ACCESS_KEY`.

If a company has its own way of signing, box cannot know it. The code then sends something made with a stand-in, and the company refuses it.

- **Hosts.** A key only ever goes to the hosts given with it, by their exact names, over HTTPS with the certificate checked. `--secret` lets the code reach these hosts and nothing more; add `--allow-net` or `--net internet` for others. Private addresses stay blocked. Only keys that sign whole requests may have a star, such as `*.s3.eu-west-1.amazonaws.com`. That is all buckets of everybody, so name the bucket if you can.
- **Only your account.** With keys that are only traded or only sign, requests that do not use them are refused. So code cannot bring its own keys to carry data away.
- **Services that hand out keys,** such as Amazon's `sts` and `iam` and Google's `iamcredentials`, are refused. box knows only the best known ones, so give a key few rights.
- **Answers.** If the API repeats the key, box puts the stand-in back. For keys that are sent, it asks for whole answers that are not compressed, and refuses compressed ones.
- **History.** `box trace` lists every request: method, address without parameters, and result.
- **Cost.** About 6 ms per start, compared with `--net internet`, and one more process while it runs.
- **Where it works.** Functions, `--container`, [sessions](#sessions), `box ready` and [AI apps](#for-ai-apps). Not with `--snapshot`, `box build`, or copies of a session.
- **Where it is kept.** In `/var/lib/box/secrets`, readable by root only and not encrypted. `box secret` lists the names and hosts, never the keys. Adding one again replaces it for new runs; what runs already keeps the old one until it ends. box does not renew temporary keys that you give it.

What it does not do:
- The code can still use the key for all that the API allows, as long as it runs. Give it a key with few rights and a spending limit.
- An API that shows the key in a changed form, for example encoded or in pieces, can give it away. So can one that lets people read back the headers they sent, at another host.
- These do not work with a stand-in: web sockets, keys in the body of other requests, links signed in the URL (presigned), streams where each event is signed, and programs that accept only a certain certificate. A signed request can have up to 32 MB, except for S3. Java programs do not trust box's certificate, because Java keeps its own list.

The sandbox trusts one more certificate authority, made for this run and used only for these hosts. Its key stays outside. Python, Node.js, curl, Git, gRPC and most others find it through variables such as `SSL_CERT_FILE`, which box sets unless you do. They then use the image's own list of authorities, plus this one.

## For AI apps

`box-mcp` lets AI apps such as Claude Code run code in box by themselves. It speaks the Model Context Protocol (MCP), which many AI apps support, in its newest version and the older ones. The app starts it on this same machine and talks to it directly, so there is no port and no service.

The AI chooses the code, and nothing else. The images, limits and network come from a file that only root can change, and box-mcp refuses to start if somebody else could. The tools have no option for them.

    sudo box-mcp check                                              # shows what an AI may do, and prepares the images
    sudo visudo -f /etc/sudoers.d/box-mcp                           # lets the app start it without a password:
        YOU ALL=(root) NOPASSWD: /usr/local/bin/box-mcp ""
    claude mcp add --transport stdio box -- sudo -n /usr/local/bin/box-mcp

The `""` matters: it means "without any options". Other apps want the same command in their own settings, usually as `"command": "sudo", "args": ["-n", "/usr/local/bin/box-mcp"]`.

The AI gets five tools. `run_code` takes a language, the code, and if needed more files, input and a shorter time limit. It returns the result described above, with small text files and images from `out` inside it. `read_output` reads or searches output that was too long to show, only of runs from the same app. A run starts from nothing, and ends if the app cancels it or closes.

With `start_session` the AI opens a [session](#sessions), and gives it to `run_code` to keep files and variables from call to call. It can also copy one, to try something without risking what it has. `end_session` closes it. An app can only use its own sessions, and all of them end with it.

Without a settings file there are Python, JavaScript and shell, with the network off, 512 MB, 1 CPU and 30 seconds. To change that, write `/etc/box/mcp.yaml`:

```yaml
languages:            # replaces the three above
  python:
    image: data       # for example one that you built
    file: main.py     # the name that the code gets
    run: [python3]    # the command before that name
    note: use it for all calculations    # anything the AI should know
limits: {memory: 1g, cpus: 2, pids: 100, time: 60s}
network: {mode: list, allow: ["api.github.com:443"]}    # or mode: internet, or off
secrets: [EXAMPLE_API_KEY]    # from "box secret add"; the AI is told how to use it, and never sees it
runs: 4               # at the same time
sessions: 4           # open at the same time, each with its own memory limit; 0 for none
idle: 15m             # after which an unused session ends
```

For packages, [build an image](#building-images) that has them. The AI is told what is in it, and the network can stay off. After building it again, restart the app.

`/etc/box/policy.yaml` holds here too. To keep the files that runs hand back, start it with `--save FOLDER` and put that in the sudo rule as well. They are written with your rights and not root's, in a new folder for each run.

What a program prints can hold text meant to mislead the AI, for example if the code read a web page. box limits what the code can do, not what the AI does afterwards with its other tools.

## Ordinary containers
    box run --container alpine:3.22 echo hello
    box run --container -it python:3.13-alpine python3
    box run --container --strict --time 5s python:3.13-alpine python3 -c 'print(1)'

Use `--container` for programs that need to write files, or take `-p`, `-v`, `--join` or `--disk`. gVisor then uses a helper process on the server that opens the sandbox's files. Plain `--container` runs gVisor's sandbox process as root to do this; `--strict` keeps that process as nobody and leaves only the file helper privileged, so untrusted code in a container should use `--strict` (or just run as a function, which never needs root on the server).

| | Function | `--container` | `--container --strict` |
|---|---|---|---|
| Memory, CPUs, processes | 512 MB, 1, 256 | 1 GB, 2, 1024 | 512 MB, 1, 256 |
| Time limit | 10 s | none | 10 s |
| User | nobody, no privileges | the image's own, never root; no privileges | nobody, no privileges |
| gVisor on the server | nobody, no privileges | root, to open the sandbox's files | nobody; only a small file helper stays privileged |
| Files | read-only, `/tmp` in memory | writable, thrown away afterwards | read-only, `/tmp` in memory |
| Server folders, ports, joined networks | never | with `-v`, `-p`, `--join` | ports and networks only |

`--memory`, `--cpus`, `--pids` and `--time` change the limits, and so does `--disk` for containers. `box help` lists everything.

### Never root
Nothing in a sandbox runs as root, except inside [builds](#building-images). An image made for root runs as nobody instead, with `/tmp` as its home. `--user USER[:GROUP]` chooses another user, by name or number, and box refuses root there under any name. There are no privileges to regain: `su`, `sudo` and other set-user-id programs do nothing.

Most images work this way. Programs that expect root at their start need one of these:

- Their own user: PostgreSQL runs with `--user postgres`.
- An image made to run without root: `nginxinc/nginx-unprivileged` instead of `nginx`. It listens on port 8080.
- Packages (`apt`, `apk`) cannot be installed in a running sandbox. Put them in the image.

## Services in the background
    box run --container -d --name web -p 8080:8080 -v ./site:/usr/share/nginx/html nginxinc/nginx-unprivileged:alpine
    mkdir -p pgdata && sudo chown 70 pgdata    # postgres has number 70 in the alpine image
    box run --container --user postgres -d --name db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=change-me \
        -v ./pgdata:/var/lib/postgresql/data:rw postgres:17-alpine
    box ps
    box logs -f web
    box stop web db

- `-p` lets others connect in; it does not let the program connect out. Without an address in front, the port is open on every address of the server, as in Docker. `127.0.0.1:` limits it to the server itself. Only TCP.
- The program sees box's address as the caller, not the visitor's own.
- `box stop` uses the signal the image asks for and kills after 10 seconds.
- `box logs` works for `-d` runs (and for `--json` runs with long output) and keeps the latest 8 to 16 MB.
- Nothing starts again by itself after a reboot or a crash.

## Faster starts

An ordinary run takes about 0.12 s from start to finish. To make that about 0.03 s, keep some sandboxes started:

    box ready -n 3 python:3.13-slim        # keep three
    box run python:3.13-slim python3 -c 'print(1)'
    box ready                              # list them
    box ready --stop                       # end them all

- `box run` uses one by itself when the image and the options for limits, network and rules are the same. Otherwise it starts a new sandbox as usual.
- Each is used for one run and then thrown away. A replacement starts at once. If none is ready, `box run` starts a new sandbox as usual.
- If a replacement cannot start, box keeps trying, at most a minute apart. `box ready` shows what is missing and why, and `box run` warns when none is left.
- With `--code`, the ready ones hold the code as it was. After changing it, run `box ready --stop` and make new ones.
- Runs with `-t`, `-d`, `--name`, `--join`, `-p` or `-v`, and containers with `-w`, always start a new one. So does `-i` typed at a terminal.
- Each waiting sandbox takes about 20 MB of memory for a small image. They are gone after a restart of the server.
- After an update of the image, gVisor or box, the old ones stop by themselves within about ten seconds.
- The program can see a read-only file `/.box-start` (and `/.box` in functions), which is box's helper program.

## Starting with everything loaded
    echo '{"name":"Ana"}' | box run -i --snapshot --code ./my-function python:3.13-slim python3 app.py

With `--snapshot`, box starts the function once without input. When it first waits for its input, box saves its memory. Every later run begins from that point, with its libraries already loaded, and reads its own input. The code needs no changes, as long as it loads first and then reads standard input.

| Whole run, including the function | Python with many imports | Node with `http` and `crypto` |
|---|---|---|
| Normal | 744 ms | 222 ms |
| `--snapshot` | 150 ms | 170 ms |
| `box ready --snapshot` | 57 ms | 37 ms |

    box ready -n 3 --snapshot --code ./my-function python:3.13-slim python3 app.py    # loaded and waiting

- box loads it again when the image, code, command, variables or options change, after a day, and after an update of box or gVisor. Copies for different functions are never mixed.
- Nothing from one run reaches another: each starts from the saved moment, before any input.
- **Whatever happens while loading is the same in every run.** Open connections are gone, and values read then (the time, a token from the network) are old. Do such things after reading the input.
- **Random numbers.** Keys and numbers from OpenSSL, the system (`os.urandom`, `secrets`) and `crypto.randomBytes` differ in every run; box takes care of OpenSSL with a small library, `/.box/fresh.so`, for programs that load it or contain it and use the image's C library. Generators seeded while loading repeat: in Python call `random.seed()` after reading the input. In Node, `Math.random()` always repeats, and `crypto.randomUUID()` does if it was used while loading; use `crypto.randomUUID({disableEntropyCache: true})`. Other programs with a generator of their own, such as GnuTLS or fully static ones, are not covered.
- Copies are in `/var/lib/box/snapshots`, readable by root only, up to 5 GB; the oldest go first. They contain the function's memory, including values given with `-e`.
- A function that never reads standard input cannot be saved, and box says so. Loading may take a minute. Shells are recognized only with the network off.

## Speed of programs

Pure calculation runs as fast as in Docker. Programs that ask the kernel for a lot are slower, because gVisor handles each request.

- **Alpine images** get box's own memory library, which asks for memory less often. A run with many Python imports went from 2.6 s to 0.9 s, about the same as in Docker. Programs see it as `LD_PRELOAD=/.box-memory.so`. It can use more memory: 113 MB became about 160 MB in one heavy test. If a program misbehaves, or memory matters more, use `--image-memory`. If you set `LD_PRELOAD` yourself, box leaves its library out.
- **Python**: compile the files while building your image (`python -m compileall`).
- **Many small files**: keep them inside the sandbox and not in a shared folder, or pass them in as one archive.

## Networks between sandboxes
Sandboxes that join the same network can reach each other by `--name`, on every port. Nobody else can, and joining gives no other access.

    box run --container --user postgres -d --name db --join app -e POSTGRES_PASSWORD=change-me postgres:17-alpine
    box run --container -d --name web --join app -p 8080:3000 my-app-image     # connects to db:5432

- A network is only a name. There is nothing to create or remove first.
- Use `--join` more than once to be on several networks, for example to keep the database away from the public side.
- It works together with `--net internet`, `--allow-net` and `--strict`.
- A named run gets the same address again after a restart when it is free.
- A policy file cannot join networks.

## Host folders
A sandbox sees no folder of the server unless you share it with `--container -v`, for that run only.

- Shared folders are read-only. Add `:rw` to let the program change them.
- `--strict` refuses `-v`, and a policy file cannot share folders.
- box refuses `/`, `/proc`, `/sys`, `/dev`, `/run`, and its own and Docker's data, and never shares system folders such as `/etc` or `/usr` for writing. It also refuses links, because an earlier run may have planted them.
- Treat anything written in an `:rw` folder as untrusted. Do not run files from there as root, or follow links there.
- The program needs permission as the user it runs as, by number. For a folder of your own, `--user $(id -u):$(id -g)` is easiest.
- There are no named volumes; use a folder.

## Policy files
`/etc/box/policy.yaml` changes the defaults for everyone, or use `--policy FILE`. Options on the command line win. Every line is optional:

```yaml
profile: function          # or container, or strict (a strict container)
limits:
  memory: 1g
  cpus: 2
  pids: 1024
  disk: 10g
  time: none
network:
  mode: list               # off, internet or list
  allow: ["api.example.com:443"]
  block: ["203.0.113.0/24"]   # always added to --block-net
trace:
  files: false
kill: [ptrace, lost-events]   # replaces the default list; launch-rate is the third
programs: []               # as with --only-program
```

## Seeing what it did
    box trace            # the latest run; follows it live while it runs
    box trace 3fa2       # one run, by the start of its number
    box trace -l         # recent runs
    box trace --json     # one JSON object per line, for scripts

Every run records program launches with their arguments, connection attempts with the firewall's decision, name lookups and how the run ended. `--trace-files` adds every file opened, which roughly doubles the cost of opening a file.

- Histories are in `/var/lib/box/history`, readable by root only. Values given with `-e` are not recorded, but program arguments are, including any passwords in them.
- One run keeps up to 16 MB of events. box keeps the last 200 runs, up to 2 GB.
- Events that could not be recorded show as `LOST` with a count. If a sandbox is killed at the exact moment events are being lost, that last count can be missing.
- With the network off, only connections are recorded, not single UDP packets sent without connecting. Nothing leaves the sandbox either way.

## What gets a run killed
| Rule | Container | Function, or `--strict` |
|---|---|---|
| `ptrace`: trying to control or read another process (`ptrace`, `process_vm_readv`/`writev`, or opening another process's `/proc/<pid>/mem`) | killed | killed |
| `lost-events`: something could not be recorded | killed | killed, also when the history is full |
| `launch-rate`: more than 100 programs in a second | recorded | killed; with `--json`, recorded |
| Launching a program that is not on your list, or whose file was changed during the run (`--only-program PATH`) | killed | killed |
| gVisor itself does something it never should | killed by Linux | killed by Linux |
| Its rules disappear from the server's firewall | killed | killed |
| The watcher stops, or does not respond for 5 seconds | killed | killed |

- `--allow ptrace`, `--allow lost-events` or `--allow launch-rate` turns one rule off. Debuggers, `strace` and leak checkers need `--allow ptrace`.
- The `ptrace` rule is a best-effort signal, not a wall. box catches the usual ways one process reaches another's memory, including opening `/proc/<pid>/mem`, but code set on hiding it can still reach a sibling it shares the sandbox with (for example by opening that file through a directory handle or a symlink, which gVisor does not resolve for box to see). This does no harm to isolation: every process in one run is the same code under one sandbox, and a run can never reach another run's processes or the server's. Different code belongs in different runs, each its own sandbox.
- A single launch with more than about 200 KB of arguments and variables is too big to record, so it counts as `lost-events`.
- With `--only-program`, list programs of the image; those in `/code` cannot be listed. Give the real file, not a link to it. In Alpine, `ls` and most others are `/bin/busybox`. The program you start yourself is not checked. The list limits which programs start, not what an allowed one does.
- Killing takes under a millisecond, but it happens after the action. The isolation is what stops the action itself from doing harm.
- If box itself is force-killed, its sandbox is killed too. The next `box run` or `box clean` removes what is left.

## Network

| Network | What the program can reach |
|---|---|
| off (default) | only itself |
| `--net internet` | public addresses; never private ranges, cloud metadata, this server or other sandboxes |
| `--allow-net HOST:PORT` | only the listed names and ports |
| `--secret NAME` | only the hosts of that [secret](#secrets), on top of what else is allowed |
| `--join NETWORK` | also the sandboxes that joined the same one |

If your infrastructure has public addresses, add them with `--block-net CIDR`.

Exit codes: the program's own, 123 killed by a rule, 124 out of time, 125 box failed, 127 the program could not start.

## Good to know
- If a sandbox does not start within 30 seconds, box gives up and writes where it was stuck to `/var/lib/box/stuck.txt`.
- The first networked run turns on IPv4 forwarding for the server, and it stays on.
- List mode works by address, so other sites on the same shared CDN address are reachable too.
- IPv6 is off inside sandboxes.
- The network limits live in this server's firewall. If something clears or changes them (`iptables -F`, some firewall reloads), box notices, cuts the network and kills the sandboxes affected. They do not start again by themselves. Where `iptables` uses nf_tables, as on current systems, Linux reports each change and box reacts at once. On older ones box looks twice a second. A rule that someone adds in front of box's own, such as one that accepts everything, is not noticed.
- Not in this version: building from a Dockerfile, sending images to a registry, Compose files, joining a running sandbox (`exec`), named volumes and published UDP ports.

## Where things are
| Folder | What it holds |
|---|---|
| `cmd/box` | the commands: `run`, `ps`, `logs`, `stop`, `trace` and the rest |
| `cmd/box-mcp` | the server for AI apps |
| `cmd/box-helper` | the small program box carries inside itself: watcher, guard, the waiting part of ready sandboxes, and the part of a session that runs its commands |
| `internal/sandbox` | starting, saving, watching and ending sandboxes, and building images |
| `internal/network` | links, firewall, name lookups and joined networks |
| `internal/options` | the command line and policy files |
| `internal/secrets` | the keys, and the process that puts them into requests |
| `internal/setup` | `box setup`: which gVisor and containerd box installs, and how |
| `internal/drop` | how the helper processes give up their rights |
| `internal/history` | the record of what each run did |
| `internal/state` | which process owns which run |
| `internal/erofs` | writing the read-only files that functions run from |
| `internal/recipe` | `box.yaml` and `box.lock` |
| `internal/protocol` | what box and its helper tell each other |
| `internal/parts` | the helper and the two libraries inside box, with the libraries' C code in `src` |
| `test` | the tests, with their small programs in `tools` |

## Tests
    go build -o /tmp/fakedns ./test/tools/fakedns && ./test/attack.sh   # escape attempts, about 40 s
    ./test/function.sh                                            # functions, about 40 s, also needs fakedns, gcc and erofs-utils
    ./test/json.sh                                                # results, writable folder, files handed back, 600 starts, about 60 s, also needs fakedns
    ./test/mcp.py                                                 # the server for AI apps, about 60 s, also needs fakedns, Python and sudo
    ./test/session.py                                             # sessions and their copies, about 100 s, also needs Python; its parts can run side by side
    ./test/secret.py                                              # secrets, and code that tries to get them, about 100 s, also needs fakedns, Python, openssl and ip; with the libraries of Amazon and Google and two storage servers it tries more, see the top of the file
    ./test/build.py                                               # building images, about 65 s, also needs fakedns, Python, ip and dpkg-deb; --real installs from the real sites
    ./test/snapshot.sh                                            # saved functions, about 60 s, also needs fakedns
    ./test/trace.sh                                               # histories, about 40 s
    ./test/ready.sh                                               # ready sandboxes, about 25 s
    ./test/memory.sh                                              # the memory library, about 40 s, downloads some images
    ./test/kill.sh                                                # bad and normal programs, about 55 s
    ./test/daily.sh                                               # services, folders, ports, policies, about 15 s
    ./test/join.sh                                                # networks between sandboxes, about 35 s
    ./test/firewall.sh                                            # clears the firewall under running sandboxes, about 25 s
    ./test/images.sh ""; ./test/images.sh --container             # six popular images

GitHub runs these on every change, each on a machine of its own (`.github/workflows/tests.yml`). On a fresh Ubuntu machine, `test/setup.sh` installs everything they need, fakedns included. Run them one after the other: several look at, or change, things that the whole machine shares. nginx and PostgreSQL are expected to fail in `./test/images.sh ""`, because their images do not run as functions.

`attack.sh` needs outgoing access to 1.1.1.1 on port 80.

    ./release.sh v0.0.0-test && sudo ./test/install.sh dist       # the install command, about 35 s; changes the server it runs on

## Making a release
Push a tag such as `v0.1.0`, or publish a release with a new tag on GitHub's release page. GitHub then builds the downloads, installs them on clean machines, and adds them to the release if all of that works, after about three minutes (`.github/workflows/release.yml`). `./release.sh VERSION` makes the same files here.

For a newer gVisor or containerd, change its version and checksum at the top of `internal/setup/setup.go`.

## License
Copyright (C) 2026 DiegoFHG

box is free software under the [GNU Affero General Public License, version 3](LICENSE) only. It comes without any warranty.

Additional permission under section 7 of that license: programs, images and code that you run with box do not come under box's license because box runs them or loads its libraries into them. You may license them as you like.

The libraries built into box keep their own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Include that file and LICENSE when you pass on the built program. After changing a library, run `./notices.sh`.
