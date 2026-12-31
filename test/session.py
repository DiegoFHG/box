#!/usr/bin/env python3
"""Sessions: what stays, what is limited, copies, and code that tries to disturb its session. Needs root and box on the PATH. Its parts can run at the same time: session.py [PART...]"""
import json, os, pathlib, shutil, signal, subprocess, sys, tempfile, threading, time

failed = passed = 0
def check(name, got, want=True):
    global failed, passed
    if got == want:
        passed += 1; print("pass ", name, flush=True)
    else:
        failed += 1; print("FAIL ", name, "-- wanted", repr(want)[:300], "got", repr(got)[:900], flush=True)

W = pathlib.Path(tempfile.mkdtemp(prefix="boxsession."))
PY, NODE = "python:3.13-slim", "node:22-slim"
opened, saved = [], []
def box(*a, **k):
    k.setdefault("stdin", subprocess.DEVNULL) if "input" not in k else None
    return subprocess.run(["box", *map(str, a)], capture_output=True, text=True, timeout=60, **k)
def start(*a):
    p = box("session", "start", *a); assert p.returncode == 0, p.stderr
    opened.append(p.stdout.strip()); return opened[-1]
def run(s, *a, opts=(), **k): return box("session", "run", *opts, s, *a, **k)
def js(s, *a, opts=(), **k): return json.loads(run(s, *a, opts=("--json", *opts), **k).stdout)
def code(s, text, name="main.py", program="python3", opts=(), **k):
    d = pathlib.Path(tempfile.mkdtemp(dir=W)); (d / name).write_text(text)
    return js(s, program, name, opts=("--keep", "--code", d, *opts), **k)
def copy(s):
    p = box("session", "copy", s); assert p.returncode == 0, p.stderr
    opened.append(p.stdout.strip()); return opened[-1]
alive = lambda s: s in box("ps").stdout
SMALL = lambda r: [r["ended"], r["exit_code"], r["stdout"]]
def over(s):
    for _ in range(50):
        if not alive(s): return True
        time.sleep(.1)
    return False

def basics():
    s = start("--name", "keeper", PY)
    p = run("keeper", "sh", "-c", "echo out; echo err >&2; echo 1 >f; pwd; id -u; exit 3")
    check("output, errors, exit code, folder, user", [p.stdout, p.stderr, p.returncode], ["out\n/work\n65534\n", "err\n", 3])
    check("files stay", run(s, "cat", "f").stdout, "1\n")
    check("input", run(s, "wc", "-c", opts=("-i",), input="x" * 3_000_000).stdout, "3000000\n")
    check("input that nobody reads", run(s, "true", opts=("-i",), input="x" * 3_000_000).returncode, 0)
    check("variables and folder of one command", run(s, "sh", "-c", "echo $A; pwd", opts=("-e", "A=b", "-w", "/tmp")).stdout, "b\n/tmp\n")
    check("no such program", [run(s, "nosuch").returncode, "nosuch" in run(s, "nosuch").stderr], [127, True])
    check("a server goes on in the background", [run(s, "sh", "-c", "python3 -m http.server 8000 >/dev/null 2>&1 &").returncode,
        run(s, "python3", "-c", "import time,urllib.request as u; time.sleep(.6); print(u.urlopen('http://127.0.0.1:8000').status)").stdout], [0, "200\n"])
    d = W / "in"; (d / "sub").mkdir(parents=True); (d / "sub/a").write_text("new"); (d / "f").write_text("2"); (d / "l").symlink_to("f"); os.chmod(d / "f", 0o755)
    o = W / "o"; o.mkdir()
    r = js(s, "sh", "-c", "cat sub/a f l; test -x f; mkdir -p out/x; echo 5 >out/x/y", opts=("--code", d, "--out", o))
    check("files in and out", [SMALL(r), r["files"], (o / "x/y").read_text()], [["finished", 0, "new22"], [{"name": "x/y", "bytes": 2}], "5\n"])
    shutil.rmtree(o); o.mkdir()
    r = js(s, "sh", "-c", "echo 6 >out/z", opts=("--out", o)); check("only new files are handed back", [x["name"] for x in r["files"]], ["z"])
    r = js(s, "python3", "-c", "print('q'*50000)")
    check("long output can be read in full", [r["output_cut"]["see"], len(box("logs", r["run"]).stdout)], ["box logs " + r["run"], 50001])
    check("nothing of the output is taken for another's", run(s, "true").stdout, "")
    r = js(s, "sh", "-c", "yes & sleep .3; echo $! >pid"); check("a noisy program in the background", [r["ended"], r["exit_code"]], ["finished", 0])
    check("does not reach later commands", js(s, "sh", "-c", "sleep .2; echo a")["stdout"], "a\n")
    run(s, "sh", "-c", "kill $(cat pid)")
    got = []; t = [threading.Thread(target=lambda i=i: got.append((i, run(s, "sh", "-c", f"sleep .2; echo {i}").stdout))) for i in range(5)]
    [x.start() for x in t]; [x.join() for x in t]; check("commands at the same time take turns", sorted(got), [(i, f"{i}\n") for i in range(5)])
    t = subprocess.run(["box", "trace", "--json", "-l"], capture_output=True, text=True)
    check("ps shows it", "session" in box("ps").stdout)
    p = box("session", "stop", s); check("stop", [p.returncode, alive(s)], [0, False])
    check("then it is over", "is over: stopped: somebody asked" in run(s, "true").stderr)
    t = box("trace", s).stdout; check("trace shows commands and programs", ["command  1: sh -c" in t, "exec     cat f" in t, "result   1: finished, exit code 3" in t], [True] * 3)

def variables():
    s = start(PY)
    check("python", [SMALL(code(s, "x = [1]\ndef f(): return x\nprint('a')")), SMALL(code(s, "x.append(2); print(f(), input())", opts=("-i",), input="hey\n"))], [["finished", 0, "a\n"], ["finished", 0, "[1, 2] hey\n"]])
    r = code(s, "1/0"); check("an error keeps them", [r["exit_code"], r["variables"], "ZeroDivisionError" in r["stderr"], "/.box" in r["stderr"], code(s, "print(x)")["stdout"]], [1, "kept", True, False, "[1, 2]\n"])
    r = code(s, "import sys; sys.exit(4)"); check("so does exit", [r["exit_code"], r["variables"]], [4, "kept"])
    r = code(s, "while True: pass", opts=("--time", "1s")); check("and running out of time", [r["ended"], r["variables"], code(s, "print(x)")["stdout"]], ["timeout", "kept", "[1, 2]\n"])
    r = code(s, "import signal,time\nsignal.signal(signal.SIGINT, signal.SIG_IGN)\nwhile True: time.sleep(1)", opts=("--time", "1s"))
    check("not if it will not stop", [r["ended"], r["variables"], code(s, "print('x' in globals())")["stdout"], alive(s)], ["timeout", "lost", "False\n", True])
    r = code(s, "import os; os._exit(9)"); check("nor if it ends itself", [r["exit_code"], r["variables"], code(s, "print(1)")["stdout"]], [9, "lost", "1\n"])
    check("only for what can be kept", run(s, "sh", "x", opts=("--keep",)).returncode, 2)
    n = start(NODE); c = lambda t, **k: code(n, t, "main.mjs", "node", **k)
    check("node", [c("import fs, { statSync as st } from 'fs'\nconst a = await 7; let b = { c: 1 }\nexport function f() { return a }\nconsole.log(a)")["stdout"], c("const a = 8; console.log(a, b, f(), typeof fs.statSync, typeof st, import.meta.filename)")["stdout"]], ["7\n", "8 { c: 1 } 8 function function /work/main.mjs\n"])
    check("text that looks like an import stays", c("const t = `\nimport x from 'y'\nimport('z')`; console.log(t); console.log(typeof (await import('path')).join)")["stdout"], "\nimport x from 'y'\nimport('z')\nfunction\n")
    r = c("setTimeout(() => console.log('late'), 100); null.x"); check("error, and what was already going on", [r["exit_code"], r["stdout"], "main.mjs:1" in r["stderr"], "/.box" in r["stderr"]], [1, "late\n", True, False])
    r = c("setInterval(() => {}, 10); setTimeout(() => process.exit(5), 50)"); check("exit", [r["exit_code"], c("console.log(b)")["stdout"]], [5, "{ c: 1 }\n"])
    r = c("await new Promise(r => setTimeout(r, 1e5))", opts=("--time", "1s")); check("time", [r["ended"], r["variables"], c("console.log(b)")["stdout"]], ["timeout", "kept", "{ c: 1 }\n"])
    r = c("while (true) {}", opts=("--time", "1s")); check("an endless loop costs the variables", [r["ended"], r["variables"], c("console.log(typeof b)")["stdout"]], ["timeout", "lost", "undefined\n"])
    r = c("setTimeout(() => { let a = []; for (let i = 0; i < 2e6; i++) a.push({ i }); console.log('ok'); process.exit(0) }, 20); await new Promise(() => {})"); check("cleaning up memory while it waits", SMALL(r), ["finished", 0, "ok\n"])
    check("input", c("import { readFileSync } from 'fs'; console.log(readFileSync(0, 'utf8'))", opts=("-i",), input="in")["stdout"], "in\n")

def copies():
    s = start("--time", "7s", PY); code(s, "x = 1; import ssl, random; open('f', 'w').write('one')")
    run(s, "sh", "-c", "python3 -m http.server 8000 >/dev/null 2>&1 & sleep .7")
    a, b = copy(s), copy(s)
    check("a copy has the variables, files and programs", [code(a, "x += 1; print(x, open('f').read())")["stdout"], run(a, "python3", "-c", "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000').status)").stdout], ["2 one\n", "200\n"])
    run(b, "sh", "-c", "echo two >f")
    check("and goes its own way", [code(s, "print(x, open('f').read())")["stdout"], code(b, "print(x, open('f').read())")["stdout"]], ["1 one\n", "1 two\n\n"])
    keys = [code(i, "print(ssl.RAND_bytes(16).hex())")["stdout"] for i in (s, a, b)]; check("their OpenSSL keys differ", len(set(keys)), 3)
    c = copy(a); check("a copy of a copy", code(c, "print(x)")["stdout"], "2\n")
    check("limits are copied too", js(c, "sleep", "20")["message"], "stopped: out of time (7s)")
    check("rules as well", [js(c, "python3", "-c", "import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(3)")["ended"], over(c), alive(a)], ["killed_by_rule", True, True])
    name = "test-saved"; saved.append(name); box("session", "forget", name)
    check("save", [box("session", "save", s, name).returncode, name in box("session", "saved").stdout, box("session", "save", s, name).returncode], [0, True, 1])
    box("session", "stop", s, a, b)
    f = start("--from", name, "--name", "again"); check("start from it later", code("again", "print(x)")["stdout"], "1\n")
    check("network and memory stay as they were", box("session", "start", "--from", name, "--net", "internet").returncode, 2)
    j = pathlib.Path("/var/lib/box/saved") / name / "session.json"; t = json.loads(j.read_text()); j.write_text(json.dumps({**t, "Args": ["--memory", "2g", *t["Args"]]}))
    p = box("session", "start", "--from", name); check("changed limits are noticed", [p.returncode, "another" in p.stderr], [125, True])
    check("forget", [box("session", "forget", name).returncode, box("session", "start", "--from", name).returncode, box("session", "forget", "../logs").returncode], [0, 2, 2])

def network():
    s = start("--allow-net", "good.test-site.com:80", PY)
    probe = "import socket\ntry: socket.create_connection(('10.0.0.1', 80), 1); print('open')\nexcept OSError as e: print('no')"
    r = js(s, "python3", "-c", probe); check("blocked places are in the result", [r["stdout"], len(r["blocked"]), r["network"]], ["no\n", 1, "only good.test-site.com:80"])
    check("once", js(s, "true").get("blocked"), None)
    c = copy(s); r = js(c, "python3", "-c", probe); check("a copy has the same rules", [r["stdout"], len(r.get("blocked", []))], ["no\n", 1])
    ips = [run(i, "cat", "/etc/hosts").stdout.split("\n")[1].split()[0] for i in (s, c)]; check("and an address of its own", len(set(ips)), 2)

def hostile():
    s = start("--memory", "256m", PY)
    run(s, "sh", "-c", "for i in 1 2 3 11 15; do kill -$i 1; done"); check("most signals do not reach the program inside", run(s, "echo", "ok").stdout, "ok\n")
    run(s, "sh", "-c", "kill -9 -1"); check("killing everything leaves it as well", run(s, "echo", "ok").stdout, "ok\n")
    t = start(PY); r = js(t, "sh", "-c", "kill -9 1"); check("killing it by number ends the session, and only that one", [r["ended"], r["session_ended"], over(t), alive(s)], ["stopped", True, True, True])
    t = start(PY); r = js(t, "sh", "-c", "kill -19 1", opts=("--time", "2s")); check("so does stopping it", [r["session_ended"], r["seconds"] < 7, over(t)], [True] * 3)
    o = W / "ho"; o.mkdir()
    r = js(s, "sh", "-c", "rm -rf out; ln -s /etc out; ln -s /etc/passwd p", opts=("--out", o)); check("links instead of files", [r["ended"], all((o / x["name"]).is_file() and not (o / x["name"]).is_symlink() for x in r.get("files", []))], ["finished", True])
    planted = pathlib.Path("/etc/box-leak-test"); planted.write_text("host secret")
    try: check("and those are the image's, not this server's", ["passwd" in str(r["files"]), any(b"host secret" in p.read_bytes() for p in o.rglob("*") if p.is_file()), run(s, "test", "-e", planted).returncode], [True, False, 1])
    finally: planted.unlink()
    forged = r"""import struct,json,os
def frame(k,b): return k+struct.pack('>I',len(b))+b
def f(h): h=json.dumps(h).encode(); return struct.pack('>I',len(h))+h
bad=frame(b'F',f({'Name':'../../evil','Size':1})+b'x')+frame(b'D',b'{"Code":0}')+frame(b'Z',b'')+b'1\xff\xff\xff\xff'
for p in ('/proc/1/fd/1','/proc/1/fd/0'):
    try: os.write(os.open(p,os.O_WRONLY),bad); print('written')
    except OSError as e: print(e)
"""
    t = start(PY); o2 = W / "ho2"; o2.mkdir(); r = js(t, "python3", "-c", forged, opts=("--out", o2)); time.sleep(.5)
    print("info  forged messages:", repr(r["stdout"]), r["message"], alive(t))
    check("forged messages reach nothing else", [(W / "evil").exists(), (W.parent / "evil").exists(), list(o2.iterdir()), run(s, "echo", "ok").stdout], [False, False, [], "ok\n"])
    r = js(s, "python3", "-c", "x=[bytearray(b'x'*(1<<20)) for _ in range(600)]"); check("too much memory", r["ended"], "memory")
    if not alive(s): s = start("--memory", "256m", PY)
    r = js(s, "sh", "-c", ":(){ :|:& };:", opts=("--time", "3s")); print("info  fork bomb:", r["ended"], r["message"], alive(s))
    check("a fork bomb ends in time", r["seconds"] < 8)
    if alive(s): box("session", "stop", s)
    s = start("--only-program", "/usr/bin/cat", PY); check("only listed programs", [js(s, "cat", "/etc/hostname")["ended"], js(s, "ls")["ended"], over(s)], ["finished", "killed_by_rule", True])
    for bad in (["-d", PY], ["--container", PY], ["-v", "/tmp:/x", PY], ["-p", "1:1", PY], ["--idle", "x", PY], [PY, "sh"], ["--from", "../x"], ["--from", "nope"]):
        check("refused: " + " ".join(bad), box("session", "start", *bad).returncode, 2)

def ends():
    s = start("--idle", "2s", PY); run(s, "true"); time.sleep(1.2); run(s, "true"); time.sleep(1.2); check("a command begins the wait anew", alive(s)); time.sleep(1.8); check("an unused session ends", alive(s), False)
    s = start(PY); p = subprocess.Popen(["box", "session", "run", s, "sleep", "8"]); time.sleep(.6); p.kill(); p.wait(); t = time.time()
    check("a command that nobody waits for is ended", [run(s, "sh", "-c", "pgrep -x sleep || echo none; true").stdout, time.time() - t < 3], ["none\n", True])
    p = subprocess.Popen(["box", "session", "run", s, "sleep", "8"], stderr=subprocess.DEVNULL); time.sleep(.6); p.send_signal(signal.SIGINT); check("Ctrl-C", [p.wait(5), run(s, "echo", "ok").stdout], [130, "ok\n"])
    owner = int(pathlib.Path(f"/run/box/runs/{s}/owner").read_text().split()[0]); os.kill(owner, signal.SIGKILL); time.sleep(1)
    check("without its box process it is gone", run(s, "true").returncode, 125); box("clean")
    check("and cleaned up", [os.path.exists(f"/run/box/runs/{s}"), subprocess.run(["pgrep", "-f", s], capture_output=True).stdout], [False, b""] )

parts = dict(basics=basics, variables=variables, copies=copies, network=network, hostile=hostile, ends=ends)
try:
    for name in sys.argv[1:] or parts:
        print("--", name); parts[name]()
finally:
    for s in opened:
        if alive(s): box("session", "stop", s)
    for n in saved: box("session", "forget", n)
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{passed} passed, {failed} failed"); sys.exit(failed > 0)
