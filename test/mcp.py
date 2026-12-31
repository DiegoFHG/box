#!/usr/bin/env python3
"""box-mcp, the way an AI app uses it. Needs root, sudo, box and box-mcp on the PATH, and fakedns. Moves /etc/box/mcp.yaml away while it runs."""
import base64, json, os, pathlib, pwd, shutil, subprocess, sys, tempfile, threading, time
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tools"))
from mcp import App

failed = passed = 0
def check(name, got, want=True):
    global failed, passed
    if got == want:
        passed += 1; print("pass ", name)
    else:
        failed += 1; print("FAIL ", name, "-- wanted", repr(want)[:300], "got", repr(got)[:600])

W = pathlib.Path(tempfile.mkdtemp(prefix="boxmcp."))
CONF = pathlib.Path("/etc/box/mcp.yaml"); CONF.parent.mkdir(exist_ok=True)
HAD = CONF.with_name("mcp.yaml.test-saved") if CONF.exists() else None
if HAD: CONF.rename(HAD)
dns = subprocess.Popen([os.environ.get("FAKEDNS", "/tmp/fakedns")], stdout=subprocess.DEVNULL)
def refused(text, name, *args):
    CONF.write_text(text)
    p = subprocess.run(["box-mcp", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    check("refused: " + name, p.returncode == 1 and p.stderr.startswith("box-mcp:") and p.stdout == "")
try:
    print("-- both versions of the protocol")
    a, m = App("box-mcp"), App("box-mcp", modern=True)
    check("handshake", [a.info["protocolVersion"], a.info["serverInfo"]["name"]], ["2025-11-25", "box"])
    check("discovery", "2026-07-28" in json.dumps(m.ask("server/discover")["result"]))
    ta, tm = a.ask("tools/list")["result"]["tools"], m.ask("tools/list")["result"]["tools"]
    check("the same tools", [[t["name"] for t in x] for x in (ta, tm)], [["end_session", "read_output", "run_code", "start_session"]] * 2)
    run = ta[2]
    check("nothing about limits can be chosen", sorted(run["inputSchema"]["properties"]), ["code", "files", "input", "language", "seconds", "session"])
    check("the description says what holds", all(x in run["description"] for x in ("Network: off", "512 MB", "30s", "python:3.13-slim")))
    check("size of what the AI has to read", len(json.dumps(ta)) < 5000); print("info ", len(json.dumps(ta)), "characters")
    check("a run", [x.run("python", "print(6*7)")["stdout"] for x in (a, m)], ["42\n"] * 2)
    check("server is gone when the app is", [a.close(), m.close()], [0, 0])

    print("-- running code")
    a = App("box-mcp")
    r = a.run("python", "import sys; print(input()); print('bad', file=sys.stderr); sys.exit(3)", input="hello\n")
    check("input, output, errors, exit code", [r["ended"], r["exit_code"], r["stdout"], r["stderr"], r["network"]], ["finished", 3, "hello\n", "bad\n", "off"])
    check("no input is an empty one", a.run("python", "import sys; print(repr(sys.stdin.read()))")["stdout"], "''\n")
    check("javascript and shell", [a.run("javascript", "import os from 'os'; console.log(process.cwd(), typeof os)")["stdout"], a.run("shell", "echo $0 | tr a-z A-Z; ls")["stdout"]], ["/work object\n", "MAIN.SH\nmain.sh\nout\n"])
    r = a.run("python", "import data.m, os; print(data.m.x, open('data/b.bin','rb').read()); open('r.csv','w')", files=[{"name": "data/m.py", "content": "x='é'"}, {"name": "data/b.bin", "content": base64.b64encode(b"\0\xff").decode(), "encoding": "base64"}])
    check("files", r["stdout"], "é b'\\x00\\xff'\n")
    a.run("python", "open('/work/kept','w'); open('/tmp/kept','w')")
    check("nothing is kept", a.run("shell", "ls /work /tmp | grep kept; true")["stdout"], "")
    r = a.run("python", "import time; print('a', flush=True); time.sleep(20)", seconds=1)
    check("a shorter time", [r["ended"], r["exit_code"], r["stdout"]], ["timeout", None, "a\n"])
    text = "from os import getuid, environ\nprint(getuid(), sorted(environ))"
    check("nobody, and nothing of the server's variables", [a.run("python", text)["stdout"][:5], "SUDO" in a.run("python", text)["stdout"]], ["65534", False])

    print("-- long output")
    r = a.run("python", "for i in range(100000): print('line', i, 'NEEDLE' if i == 54321 else '')")
    check("shortened, and points to the other tool", ["read_output" in r["stdout"], "box logs" in json.dumps(r), len(r["stdout"]) < 21000, r["output_cut"]["stdout_bytes"] > 10**6], [True, False, True, True])
    check("find", a.call("read_output", run=r["run"], find="NEEDLE")[0], "54322: line 54321 NEEDLE\n")
    t = a.call("read_output", run=r["run"], from_line=5000)[0]
    check("from a line, about 10 KB", [t.startswith("5000: line 4999"), 9000 < len(t) < 13000, "more from line" in t], [True] * 3)
    check("nothing found", a.call("read_output", run=r["run"], find="nope")[2])
    other = App("box-mcp"); check("not from another app", other.call("read_output", run=r["run"])[2]); other.close()
    check("nor a path", a.call("read_output", run="../../../../etc/passwd")[2])
    r = a.run("python", "print('x'*100000 + 'FIND' + 'y'*100000)"); t = a.call("read_output", run=r["run"], find="FIND")[0]
    check("one long line", ["FIND" in t, len(t) < 2200], [True, True])

    print("-- files handed back")
    png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    r, extra, err = a.call("run_code", language="python", code=f"import base64\nopen('out/p.png','wb').write(base64.b64decode('{png}'))\nopen('out/t.txt','w').write('small')\nopen('out/b.bin','wb').write(bytes(9))\nopen('out/l.txt','w').write('z'*20000)")
    f = {x["name"]: x for x in r["files"]}
    check("image", [[x["type"], x["mimeType"], x["data"]] for x in extra], [["image", "image/png", png]])
    check("small text, and why not the rest", [f["t.txt"]["text"], f["p.png"]["shown"], "text" in f["b.bin"], "text" in f["l.txt"], "saved_in" in r], ["small", "as image 1", False, False, False])

    print("-- mistakes and tricks")
    for name, args in {"unknown language": dict(language="perl", code="1"), "no code": dict(language="python", code=" "), "other options": dict(language="python", code="1", network="internet"),
            "an image": dict(language="python", code="1", image="alpine"), "negative time": dict(language="python", code="1", seconds=-1),
            **{"file " + n: dict(language="python", code="1", files=[{"name": n, "content": ""}]) for n in ("../x", "/etc/x", "a/../../x", "", ".", "main.py", "a\0b", "a//b")},
            "file in a file": dict(language="python", code="1", files=[{"name": "a", "content": ""}, {"name": "a/b", "content": ""}]),
            "bad base64": dict(language="python", code="1", files=[{"name": "a", "content": "%", "encoding": "base64"}]),
            "too much": dict(language="python", code="1", files=[{"name": "a", "content": "x" * (9 << 20)}])}.items():
        t, _, err = a.call("run_code", **args); check("refused: " + name.replace("\0", "NUL"), err)
    check("options in the code stay code", a.run("shell", "--net internet")["ended"], "finished")
    check("a longer time than allowed is not", a.run("python", "import time; time.sleep(1); print(1)", seconds=10**12)["stdout"], "1\n")
    r = a.run("python", "import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(2)"); check("rules still hold", r["ended"], "killed_by_rule")

    print("-- many, cancelled, and gone")
    t = time.time(); ids = [a.begin("tools/call", {"name": "run_code", "arguments": {"language": "shell", "code": f"sleep 1; echo {i}"}}) for i in range(8)]
    got = [json.loads(a.end(i)["result"]["content"][0]["text"])["stdout"] for i in ids]; t = time.time() - t
    check("8 calls, 4 at a time", [got, 2 <= t < 6], [[f"{i}\n" for i in range(8)], True])
    live = lambda: subprocess.run("box ps | tail -n +2 | wc -l", shell=True, capture_output=True, text=True).stdout.strip()
    i = a.begin("tools/call", {"name": "run_code", "arguments": {"language": "shell", "code": "sleep 25"}}); time.sleep(1.5)
    before = live(); a.send({"method": "notifications/cancelled", "params": {"requestId": i}}); time.sleep(4)
    check("a cancelled call ends its run", [before, live()], ["1", "0"])
    a.begin("tools/call", {"name": "run_code", "arguments": {"language": "shell", "code": "trap '' TERM; sleep 25; sleep 25"}}); time.sleep(1.5)
    check("so does an app that goes away", [a.close(), live()], [0, "0"])
    check("no folders left", list(pathlib.Path("/tmp").glob("box-mcp-*")), [])

    print("-- sessions")
    a = App("box-mcp"); new = lambda **k: a.call("start_session", **k)
    t = new(language="python")[0]; s = t["session"]; check("start", t["languages"], ["python", "shell"])
    a.run("python", "import json\nx = 5\nopen('f','w').write('1')", session=s)
    r = a.run("python", "print(x, json.dumps(x), open('f').read())", session=s); check("variables and files stay", [r["stdout"], r["variables"], r["session"]], ["5 5 1\n", "kept", s])
    check("shell sees the files", a.run("shell", "cat f; ls", session=s)["stdout"], "1f\nmain.py\nmain.sh\nout\n")
    c = new(copy_of=s)[0]["session"]; a.run("python", "x = 9", session=c); check("a copy goes its own way", [a.run("python", "print(x)", session=i)["stdout"] for i in (s, c)], ["5\n", "9\n"])
    r = a.run("python", "for i in range(99999): print(i)", session=s); check("full output", a.call("read_output", run=r["run"], find="54321")[0], "54322: 54321\n")
    r = a.run("python", "open('out/a','w').write('hi')", session=s, files=[{"name": "d/x", "content": "y"}]); check("files", [r["files"][0]["text"], a.run("shell", "cat d/x", session=s)["stdout"]], ["hi", "y"])
    check("another image needs its own", a.call("run_code", language="javascript", code="1", session=s)[2])
    j = new(language="javascript")[0]["session"]; a.run("javascript", "const q = 1", session=j); check("javascript", a.run("javascript", "const q = 2; console.log(q)", session=j)["stdout"], "2\n")
    r = a.run("python", "import time; time.sleep(9)", session=s, seconds=1); check("time", [r["ended"], r["variables"]], ["timeout", "kept"])
    i = a.begin("tools/call", {"name": "run_code", "arguments": {"language": "python", "code": "x = 6\nimport time; time.sleep(25)", "session": s}}); time.sleep(.8); a.send({"method": "notifications/cancelled", "params": {"requestId": i}})
    check("a cancelled call keeps the session", a.run("python", "print(x)", session=s)["stdout"], "6\n")
    e = new(language="shell")[0]["session"]; check("no more than four", new(language="shell")[2]); a.call("end_session", session=e); check("end", [a.call("run_code", language="shell", code="1", session=e)[2], a.call("end_session", session=e)[2]], [True, True])
    other = App("box-mcp"); check("not for another app", [other.call("run_code", language="python", code="1", session=s)[2], other.call("start_session", copy_of=s)[2], other.call("end_session", session=s)[2]], [True] * 3); other.close()
    r = a.run("python", "import ctypes,time; ctypes.CDLL(None).ptrace(0,0,0,0); time.sleep(2)", session=c); check("rules end it", [r["ended"], r["session_ended"], a.call("run_code", language="python", code="1", session=c)[2]], ["killed_by_rule", True, True])
    check("refused options", [new()[2], new(language="python", copy_of=s)[2], new(language="python", memory="9g")[2], new(copy_of="../x")[2]], [True] * 4)
    check("all end with the app", [live() != "0", a.close(), live()], [True, 0, "0"])

    print("-- settings")
    CONF.write_text("languages:\n  small: {image: 'alpine:3.22', file: a.sh, run: [sh, -e], note: tiny}\nsessions: 0\nlimits: {memory: 200m, time: 3s}\nnetwork: {mode: list, allow: ['good.test-site.com:80']}\nruns: 1\n")
    a = App("box-mcp"); d = a.ask("tools/list")["result"]["tools"]; check("no sessions with sessions: 0", [t["name"] for t in d], ["read_output", "run_code"]); d = d[1]
    check("are what the AI is told", [all(x in d["description"] for x in ("tiny", "200 MB", "3s", "only good.test-site.com:80")), d["inputSchema"]["properties"]["language"]["enum"], d["annotations"]["openWorldHint"]], [True, ["small"], True])
    r = a.run("small", "echo $0; false; echo not"); check("and what holds", [r["stdout"], r["exit_code"], r["network"]], ["a.sh\n", 1, "only good.test-site.com:80"])
    check("time", a.run("small", "sleep 9", seconds=9)["ended"], "timeout"); a.close()
    p = subprocess.run(["box-mcp", "check"], capture_output=True, text=True); check("check", [p.returncode, "alpine:3.22" in p.stdout], [0, True])
    refused("languages: {x: {image: a}}\n", "a language without a command"); refused("limits: {time: '0'}\n", "no time limit"); refused("limts: {}\n", "a misspelt word")
    refused("network: {mode: internet, allow: ['a.b:1']}\n", "a list with mode internet"); refused("network: {mode: host}\n", "the server's own network"); refused("runs: -1\n", "less than one run"); refused("idle: '0'\n", "sessions without an end")
    refused("", "unknown options", "--net", "internet"); CONF.chmod(0o666); refused("", "settings that others can change"); CONF.unlink()

    print("-- started by a user, with sudo")
    if shutil.which("sudo"):
        user = "boxmcp-test"; subprocess.run(["useradd", "-m", user], check=True)
        rule = pathlib.Path("/etc/sudoers.d/boxmcp-test")
        try:
            home = pathlib.Path(pwd.getpwnam(user).pw_dir); save = home / "results"; save.mkdir(); uid = pwd.getpwnam(user).pw_uid; os.chown(save, uid, uid); os.chmod(W, 0o755)
            exe = shutil.which("box-mcp"); rule.write_text(f"{user} ALL=(root) NOPASSWD: {exe} --save {save}\n"); rule.chmod(0o440)
            as_user = dict(user=user, group=pwd.getpwnam(user).pw_gid, extra_groups=[], cwd="/", env={"PATH": os.environ["PATH"], "HOME": str(home)})
            check("other options need a password", subprocess.run(["sudo", "-n", exe, "--save", "/etc/cron.d"], stdin=subprocess.DEVNULL, capture_output=True, **as_user).returncode != 0)
            a = App("sudo", "-n", exe, "--save", str(save), **as_user)
            r = a.run("shell", "mkdir out/d; echo 1 >out/d/f; echo hi"); p = pathlib.Path(r["saved_in"])
            check("files are saved, and are the user's", [r["stdout"], p == save / r["run"], (p / "d/f").read_text(), (p / "d/f").stat().st_uid == uid, p.stat().st_uid == uid], ["hi\n", True, "1\n", True, True])
            check("no files, no folder", ["saved_in" in a.run("shell", "true"), len(list(save.iterdir()))], [False, 1])
            shutil.rmtree(save); victim = W / "root-only"; victim.mkdir(mode=0o755); save.symlink_to(victim)
            r = a.run("shell", "echo 1 >out/f"); check("not with root's rights", [list(victim.iterdir()), len(r.get("warnings", []))], [[], 1])
            a.close()
        finally:
            rule.unlink(missing_ok=True); subprocess.run(["userdel", "-r", user], capture_output=True)
    else:
        print("info  no sudo here")
finally:
    dns.kill(); shutil.rmtree(W, ignore_errors=True)
    CONF.unlink(missing_ok=True)
    if HAD: HAD.rename(CONF)
print(f"\n{passed} passed, {failed} failed"); sys.exit(failed > 0)
