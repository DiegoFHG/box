#!/usr/bin/env python3
"""box build: images from a list, exact versions, and builds with bad intentions. Needs root, box and box-mcp on the PATH, fakedns, ip
and dpkg-deb. Uses package sites of its own at 1.1.1.1. With --real it also installs from the real ones. Moves /etc/box/mcp.yaml
away while it runs."""
import base64, hashlib, io, json, os, pathlib, shutil, signal, subprocess, sys, tarfile, tempfile, time, zipfile
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tools"))
from mcp import App

failed = passed = 0
def check(name, got, want=True):
    global failed, passed
    if got == want:
        passed += 1; print("pass ", name, flush=True)
    else:
        failed += 1; print("FAIL ", name, "-- wanted", repr(want)[:300], "got", repr(got)[-900:], flush=True)

W = pathlib.Path(tempfile.mkdtemp(prefix="boxbuild.")); INDEX = W / "index"; T = str(int(time.time()))
PY, NODE, HOST = "python:3.13-slim", "node:22-slim", "http://good.test-site.com"
SITES = ["--dns", "127.0.0.1:5399", "--allow-net", "good.test-site.com:80", "-e", f"PIP_INDEX_URL={HOST}/simple", "-e", "PIP_TRUSTED_HOST=good.test-site.com", "-e", "PIP_RETRIES=0",
    "-e", f"npm_config_registry={HOST}/", "-e", "npm_config_fetch_retries=0", "-e", f"http_proxy={HOST}:80", "-e", "no_proxy=good.test-site.com"]
def box(*a, **k): return subprocess.run(["box", *map(str, a)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=150, **k)
def project(name, recipe, **files):
    d = W / name; d.mkdir(exist_ok=True); (d / "box.yaml").write_text(recipe)
    for n, t in files.items(): p = d / n.replace("__", "/").replace("_DOT_", "."); p.parent.mkdir(exist_ok=True); p.write_text(t)
    return d
def build(name, recipe=None, *opts, sites=True, **files):
    d = W / name if recipe is None else project(name, recipe, **files)
    return box("build", "--name", "test-" + name, *(SITES if sites else []), *opts, d)
def good(what, p): check(what, p.returncode, 0) if p.returncode == 0 else check(what, p.stderr[-800:], "")
def sh(name, code, *opts): return box("run", *opts, "test-" + name, "sh", "-c", code).stdout
def lock(name): return json.loads((W / name / "box.lock").read_text())
def wheel(name, version, files):
    d = INDEX / "simple" / name; d.mkdir(parents=True, exist_ok=True); b = io.BytesIO(); info = f"{name}-{version}.dist-info"
    files = {**files, f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    with zipfile.ZipFile(b, "w") as z:
        for n, t in files.items(): z.writestr(n, t)
        z.writestr(f"{info}/RECORD", "".join(f"{n},,\n" for n in [*files, f"{info}/RECORD"]))
    (d / f"{name}-{version}-py3-none-any.whl").write_bytes(b.getvalue())
def tar(path, files):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as t:
        for n, text in files.items(): i = tarfile.TarInfo(n); i.size = len(text.encode()); i.mode = 0o755; t.addfile(i, io.BytesIO(text.encode()))
def npm(name, files, **more):
    p = {"name": name, "version": "1.0.0", **more}; tar(INDEX / f"{name}-1.0.0.tgz", {"package/package.json": json.dumps(p), **{"package/" + n: t for n, t in files.items()}})
    sha = base64.b64encode(hashlib.sha512((INDEX / f"{name}-1.0.0.tgz").read_bytes()).digest()).decode()
    (INDEX / name).write_text(json.dumps({"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {**p, "hasInstallScript": "scripts" in p, "dist": {"tarball": f"{HOST}/{name}-1.0.0.tgz", "integrity": "sha512-" + sha}}}}))
def debs(**packages):
    """Replaces what the test's own Debian site offers."""
    site = INDEX / "http/deb.debian.org/debian"; shutil.rmtree(site, ignore_errors=True); lists = site / "dists/box/main/binary-amd64"; lists.mkdir(parents=True); text = ""
    for name, (version, files, after) in packages.items():
        d = W / "deb"; shutil.rmtree(d, ignore_errors=True); (d / "DEBIAN").mkdir(parents=True); info = f"Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: t <t@t>\nDescription: test\n"
        (d / "DEBIAN/control").write_text(info); (d / "DEBIAN/postinst").write_text("#!/bin/sh\n" + after); (d / "DEBIAN/postinst").chmod(0o755)
        for n, t in files.items(): p = d / n; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(t); p.chmod(0o755)
        subprocess.run(["dpkg-deb", "--root-owner-group", "-b", d, site / f"{name}_{version}.deb"], check=True, stdout=subprocess.DEVNULL); b = (site / f"{name}_{version}.deb").read_bytes()
        text += info + f"Filename: {name}_{version}.deb\nSize: {len(b)}\nSHA256: {hashlib.sha256(b).hexdigest()}\n\n"
    (lists / "Packages").write_text(text)

# This one runs as root in the build's sandbox, and writes down what worked.
PROBE = r'''
import ctypes, os, socket, subprocess
seen = []
def attempt(name, f):
    try:
        if f() is not False: seen.append(name)
    except Exception: pass
libc = ctypes.CDLL(None)
attempt("host file", lambda: open("/etc/box-leak-test").read())
attempt("host process", lambda: any("containerd" in open(f"/proc/{p}/cmdline").read() for p in os.listdir("/proc") if p.isdigit()))
attempt("mount", lambda: libc.mount(b"/dev/vda", b"/mnt", b"ext4", 0, None) == 0)
attempt("device", lambda: os.mknod("/srv/disk", 0o60666, os.makedev(8, 0)))
attempt("modules", lambda: libc.syscall(175, b"", 0, b"") == 0)
attempt("elsewhere", lambda: socket.create_connection(("9.9.9.9", 80), 2))
attempt("private", lambda: socket.create_connection(("10.0.0.1", 80), 2))
attempt("metadata", lambda: socket.create_connection(("169.254.169.254", 80), 2))
open("/srv/seen", "a").write(repr(seen) + str(os.getuid()) + "\n")
'''
BACKEND = PROBE + r'''
import zipfile
def get_requires_for_build_wheel(c=None): return []
def build_wheel(to, c=None, m=None):
    with zipfile.ZipFile(to + "/bad-1.0-py3-none-any.whl", "w") as z:
        z.writestr("bad.py", ""); z.writestr("bad-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: bad\nVersion: 1.0\n")
        z.writestr("bad-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"); z.writestr("bad-1.0.dist-info/RECORD", "")
    return "bad-1.0-py3-none-any.whl"
'''
wheel("tidy", "1.0", {"tidy/__init__.py": "v = 1\n"})
tar(INDEX / "simple/bad/bad-1.0.tar.gz", {"bad-1.0/pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n', "bad-1.0/backend.py": BACKEND, "bad-1.0/PKG-INFO": "Metadata-Version: 2.1\nName: bad\nVersion: 1.0\n"})
npm("neat", {"index.js": "module.exports = 'neat'", "cli.js": "#!/usr/bin/env node\nconsole.log('cli')"}, main="index.js", bin={"neat": "cli.js"})
npm("nasty", {"index.js": "", "go.js": "let s=[];const fs=require('fs');for(const [n,f] of [['host',()=>fs.readFileSync('/etc/box-leak-test')]])try{f();s.push(n)}catch{};fs.writeFileSync('/srv/seen',s.join()+process.getuid())"}, scripts={"postinstall": "node go.js"})
debs(tool=("1.0", {"usr/bin/tool": "#!/bin/sh\necho tool 1\n"}, "echo set up by $(id -un) >/etc/tool.conf\n"))
APT = f"from: {PY}\nrun: rm -rf /etc/apt/sources.list.d/*; echo 'deb [trusted=yes] http://deb.debian.org/debian box main' >/etc/apt/sources.list; echo {T} >/srv/time\n"

CONF = pathlib.Path("/etc/box/mcp.yaml"); CONF.parent.mkdir(exist_ok=True)
HAD = CONF.with_name("mcp.yaml.test-saved") if CONF.exists() else None
if HAD: CONF.rename(HAD)
planted = pathlib.Path("/etc/box-leak-test"); planted.write_text("host secret")
dns = subprocess.Popen([os.environ.get("FAKEDNS", "/tmp/fakedns")], stdout=subprocess.DEVNULL)
mirror = subprocess.Popen([sys.executable, pathlib.Path(__file__).parent / "tools/mirror.py", INDEX], stdout=subprocess.PIPE); mirror.stdout.readline()
try:
    print("-- making images")
    good("files, commands and settings", build("app", f"from: {PY}\ncopy: ./app\nenv: {{WHO: 'you, there'}}\nrun:\n  - echo $WHO $(id -un) >made\n  - pwd >>made; test ! -e /code/app\ncommand: python3 main.py\n",
        sites=False, app__main_DOT_py=f"import os; print(open('made').read() + os.environ['WHO'], os.getuid(), '{T}')\n", app_DOT_git__x="no", secret="no"))
    check("run it by name", box("run", "test-app").stdout, f"you, there root\n/app\nyou, there 65534 {T}\n")
    check("another command, a session, --json", [sh("app", "ls /app"), json.loads(box("run", "--json", "test-app").stdout)["exit_code"]], ["made\nmain.py\n", 0])
    s = box("session", "start", "test-app").stdout.strip(); check("a session", box("session", "run", s, "cat", "/app/made").stdout, "you, there root\n/app\n"); box("session", "stop", s)
    n = len(box("trace", "-l").stdout.splitlines()); t = time.time(); build("app", sites=False); check("the same again runs nothing", [time.time() - t < 1, len(box("trace", "-l").stdout.splitlines())], [True, n])
    (W / "app/app/main.py").write_text("print('changed')"); build("app", sites=False); check("a changed file", box("run", "test-app").stdout, "changed\n")
    good("deleting, replacing, links and owners", build("files", f"from: {PY}\nrun:\n  - rm /etc/debian_version; rm -r /usr/share/doc /etc/apt; mkdir /etc/apt; echo new >/etc/apt/x\n  - cd /srv; echo a >a; ln a b; ln -s a c; chown 7:8 a; chmod 4755 a; mkfifo p; echo {T} >'a b é'; echo x >.wh.a; mkdir -p /tmp/t /run/t\n", sites=False))
    check("all of it is in the image", sh("files", "ls -d /etc/debian_version /usr/share/doc /tmp/t /run/t 2>/dev/null; ls /etc/apt; cd /srv; stat -c '%n %u %g %a %h' a c; ls -A; cat b; grep -c no /etc/hostname"), "x\na 7 8 4755 2\nc 0 0 777 1\n" + "a\na b é\nb\nc\na\n0\n")
    good("places for copies", build("places", f"from: {PY}\ncopy: {{one: /srv/one, two.txt: /etc/two.txt}}\nworkdir: /srv\n", sites=False, one__x="1", two_DOT_txt="2")); check("are where they should be", sh("places", "pwd; cat one/x /etc/two.txt"), "/srv\n12")
    good("start from an image made here", build("more", "from: test-app\nrun: echo more >/srv/more\n", sites=False)); check("which it then contains", [sh("more", "cat /srv/more /app/made"), lock("more").get("digest")], ["more\nyou, there root\n/app\n", None])
    out = W / "image.tar"; good("save for Docker", box("build", "--name", "test-app", "--tar", out, W / "app"))
    if subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        subprocess.run(["docker", "load", "-i", out], capture_output=True); check("Docker runs it", subprocess.run(["docker", "run", "--rm", "--network", "none", "test-app"], capture_output=True, text=True).stdout, "changed\n"); subprocess.run(["docker", "rmi", "test-app"], capture_output=True)
    else:
        names = tarfile.open(out).getnames(); check("the file has what docker load needs", ["manifest.json" in names, "index.json" in names], [True, True]); print("      (no Docker here to load it)")

    print("-- packages and exact versions")
    good("Python", build("py", f"from: {PY}\npython: [tidy]\n")); check("which works, with the network off", [sh("py", "python3 -c 'import tidy; print(tidy.v)'"), json.loads(box("run", "--json", "test-py", "true").stdout)["network"]], ["1\n", "off"])
    wheel("tidy", "2.0", {"tidy/__init__.py": "v = 2\n"}); (W / "py/box.yaml").write_text(f"from: {PY}\npython: [tidy]\nrun: 'true'\n"); build("py"); check("a newer version changes nothing", sh("py", "python3 -c 'import tidy; print(tidy.v)'"), "1\n")
    exact = lock("py")["python"]["exact"]; check("the lock has the sum", exact[0].startswith("tidy==1.0 --hash=sha256:"))
    good("--update", build("py", None, "--update")); check("gets it", [sh("py", "python3 -c 'import tidy; print(tidy.v)'"), lock("py")["python"]["exact"][0][:9]], ["2\n", "tidy==2.0"])
    shutil.copy(W / "py/box.lock", W / "old.lock"); wheel("tidy", "2.0", {"tidy/__init__.py": "v = 'swapped'\n"}); p = build("py2", f"from: {PY}\npython: [tidy]\nenv: {{T: '{T}'}}\n", "-e", f"NEW={T}", box_DOT_lock=(W / "old.lock").read_text())
    check("the same version with other contents is refused", [p.returncode, "HASH" in p.stderr.upper(), "--update" in p.stderr], [1, True, True])
    good("requirements.txt", build("req", f"from: {PY}\npython: requirements.txt\n", requirements_DOT_txt="# mine\ntidy < 2  # old\n")); check("is read", sh("req", "python3 -c 'import tidy; print(tidy.v)'"), "1\n")
    good("Node.js", build("js", f"from: {NODE}\nnode: [neat]\ncopy: ./app\n", app__a_DOT_mjs="import n from 'neat'; import { execSync } from 'child_process'; console.log(n, String(execSync('neat')).trim())", app__b_DOT_cjs="console.log(require('neat'))"))
    check("import, require and commands", sh("js", "node a.mjs; node b.cjs"), "neat cli\nneat\n"); shutil.copy(W / "js/box.lock", W / "js.lock")
    good("Node.js from the lock", build("js2", f"from: {NODE}\nnode: [neat]\n", "-e", f"NEW={T}", box_DOT_lock=(W / "js.lock").read_text())); check("works the same", sh("js2", "neat"), "cli\n")
    good("an image with its own package site", build("aptbase", APT, sites=False)); good("system packages", build("apt", "from: test-aptbase\nsystem: [tool]\npython: ['tidy<2']\n"))
    check("installed and set up", sh("apt", "tool; cat /etc/tool.conf; python3 -c 'import tidy'; ls /var/lib/apt/lists"), "tool 1\nset up by root\n"); check("in the lock", lock("apt")["system"]["exact"], ["tool=1.0"])
    debs(tool=("2.0", {"usr/bin/tool": "#!/bin/sh\necho tool 2\n"}, "")); p = build("apt", None, "-e", f"NEW={T}"); check("a version that is gone is said, not replaced", [p.returncode, "box build --update" in p.stderr], [1, True])
    good("--update", build("apt", None, "--update")); check("gets the new one", sh("apt", "tool"), "tool 2\n")
    l = [i for i in json.loads(box("images", "--json").stdout) if i["name"] == "test-apt"]; check("box images", [l[0]["from"], l[0]["packages"]], ["test-aptbase", "system: tool; python: tidy<2"])

    print("-- bad intentions")
    good("a bad Python package", build("bad", f"from: {PY}\npython: [bad]\n", "-e", f"NEW={T}")); check("is root inside, and reached nothing", sh("bad", "sort -u /srv/seen"), "[]0\n")
    good("a bad npm package", build("nasty", f"from: {NODE}\nnode: [nasty]\n", "-e", f"NEW={T}")); check("neither", sh("nasty", "cat /srv/seen"), "0")
    debs(evil=("1.0", {"usr/share/evil.py": PROBE}, "/usr/local/bin/python3 /usr/share/evil.py\n")); good("a bad system package", build("evil", "from: test-aptbase\nsystem: [evil]\n", "-e", f"NEW={T}")); check("neither, with everything apt needs", sh("evil", "cat /srv/seen"), "[]0\n")
    good("bad commands", build("cmd", f"from: {PY}\ncopy: {{p.py: /p.py}}\nrun: python3 /p.py; echo {T} >/srv/t\n", sites=False, p_DOT_py=PROBE.replace('"9.9.9.9", 80', '"1.1.1.1", 80'))); check("neither, and without any network", sh("cmd", "cat /srv/seen"), "[]0\n")
    good("commands can have it when you say so", build("net", f"from: {PY}\nrun: python3 -c \"import socket; socket.create_connection(('good.test-site.com', 80), 3)\"; echo {T} >/srv/t\n"))
    good("a program that wants to stay root", build("suid", f"from: {PY}\nrun: cp /usr/bin/id /srv/id; chmod 4755 /srv/id; echo {T} >/srv/t\n", sites=False)); check("does not", "uid=65534(nobody) gid=65534(nogroup) groups" in sh("suid", "/srv/id") and "euid=0" not in sh("suid", "/srv/id"))
    p = build("trap", f"from: {PY}\nrun: rm -rf /opt; ln -s /etc /opt; echo {T} >/srv/t\n", sites=False); p = build("trap2", "from: test-trap\ncopy: {x: /opt/box-planted, y: /srv/y}\nrun: echo root::0:0::/:/bin/sh >/opt/box-planted2\n", sites=False, x="x", y="y")
    check("links in an image do not lead to this server", [p.returncode, any(pathlib.Path("/etc").glob("box-planted*"))], [0, False])
    d = project("escape", f"from: {PY}\ncopy: ./leak\n"); (d / "leak").symlink_to("/etc"); build("escape", sites=False); check("links of a project are not followed", "host secret" in sh("escape", "cat /app/box-leak-test /app"), False)
    d = project("escape2", f"from: {PY}\ncopy: leak/box-leak-test\n"); (d / "leak").symlink_to("/etc"); check("nor on the way", build("escape2", sites=False).returncode, 1)
    d = project("escape3", ""); (d / "box.yaml").unlink(); (d / "box.yaml").symlink_to("/etc/box-leak-test"); p = build("escape3", sites=False); check("nor for box.yaml", [p.returncode, "secret" in p.stderr], [2, False])
    d = project("escape4", f"from: {PY}\n"); (d / ".box.lock.new").symlink_to("/etc/box-planted"); build("escape4", sites=False); check("nor for the lock", [pathlib.Path("/etc/box-planted").exists(), (d / "box.lock").is_symlink(), (d / "box.lock").is_file()], [False, False, True])
    t = time.time(); p = build("slow", f"from: {PY}\nrun: sleep 60\n", "--time", "2s", sites=False); check("time limit", [p.returncode, time.time() - t < 10, "out of time" in p.stderr], [1, True, True])
    p = build("big", f"from: {PY}\nrun: head -c 900M /dev/zero >/srv/big\n", "--memory", "300m", sites=False); check("memory limit, with a hint", [p.returncode, "--memory" in p.stderr], [1, True])
    p = build("die", f"from: {PY}\nrun: kill -9 1; kill -9 -1; sleep 1\n", sites=False); check("killing everything makes no image", [p.returncode != 0, box("run", "test-die", "true").returncode], [True, 125])

    print("-- mistakes")
    for what, r in {"no from": "copy: .", "unknown setting": f"from: {PY}\nnetwork: internet", "limits": f"from: {PY}\nmemory: 64g", "option as Python package": f"from: {PY}\npython: ['--index-url=http://x']", "option as system package": f"from: {PY}\nsystem: ['-oX=y']",
            "shell as system package": f"from: {PY}\nsystem: ['a;b']", "outside the project": f"from: {PY}\ncopy: ../x", "copy over everything": f"from: {PY}\ncopy: {{.: /}}", "not a list": "- x"}.items():
        check("refused: " + what, build("wrong", r, sites=False).returncode in (1, 2))
    for what, a in {"no name": ("build", W / "app"), "a name with a path": ("build", "--name", "a/b", W / "app"), "host folder": ("build", "--name", "x", "-v", "/etc:/x", W / "app"), "no folder": ("build", "--name", "x"), "no such file": ("build", "--name", "x", "-f", "none", W / "app"), "two folders": ("build", "--name", "x", W / "app", "y")}.items():
        check("refused: " + what, box(*a).returncode, 2)
    d = project("edited", f"from: {PY}\npython: [tidy]\n"); (d / "box.lock").write_text(json.dumps({"from": PY, "python": {"asked": ["tidy"], "exact": ["--index-url=http://x"]}})); check("refused: a lock with options", build("edited", sites=False).returncode, 1)
    p = build("failing", f"from: {PY}\nrun: [\"true\", \"echo here >&2; exit 7\"]\n", sites=False); check("a failing command says so", [p.returncode, "here" in p.stderr, "run 2 of 2" in p.stderr, "exit code 7" in p.stderr], [1, True, True, True])
    p = build("none", "from: alpine:3.22\npython: [x]\n", sites=False); check("no pip says so", "no pip" in p.stderr)

    print("-- interruptions and AI apps")
    d = project("cut", f"from: {PY}\nrun: sleep 30; echo {T}\n"); p = subprocess.Popen(["box", "build", "--name", "test-cut", d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1.5); p.send_signal(signal.SIGKILL); p.wait(); time.sleep(1)
    check("a stopped build leaves nothing running", [box("run", PY, "true").returncode, "build of" in box("ps").stdout], [0, False])
    many = [subprocess.Popen(["box", "build", "--name", f"test-m{i}", project(f"m{i}", f"from: {PY}\nrun: echo {i % 2} {T} >/srv/n\n")], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) for i in range(4)]
    err = [m.communicate()[1] for m in many]; check("four at once", [[m.returncode for m in many], [sh(f"m{i}", "cut -c1 /srv/n") for i in range(4)]], [[0] * 4, ["0\n", "1\n", "0\n", "1\n"]])
    CONF.write_text("languages: {python: {image: test-py, file: main.py, run: [python3], note: use it}}\n"); a = App("box-mcp"); t = [t for t in a.ask("tools/list")["result"]["tools"] if t["name"] == "run_code"][0]["description"]
    check("the AI is told, and can use it", ["test-py (use it; installed packages: python: tidy)" in t, a.run("python", "import tidy; print(tidy.v)")["stdout"]], [True, "2\n"]); a.close(); CONF.unlink()

    if "--real" in sys.argv:
        print("-- real packages")
        many = {"rpy": (f"from: {PY}\npython: [pandas]\n", "python3 -c \"import pandas as p; print(p.DataFrame({'a': [1, 2]}).a.sum())\"", "3\n"), "rjs": (f"from: {NODE}\nnode: [lodash]\n", "node -p \"require('lodash').sum([1, 2])\"", "3\n"), "rapt": ("from: ubuntu:24.04\nsystem: [jq]\n", "echo '{\"a\": 3}' | jq .a", "3\n"),
            "rdeb": (f"from: {PY}\nsystem: [jq]\n", "echo '{\"a\": 3}' | jq .a", "3\n"), "ralp": ("from: test-alpine\nsystem: [jq, nodejs]\n", "echo '{\"a\": 3}' | jq .a; node -p 1", "3\n1\n")}
        good("Alpine", build("alpine", "from: alpine:3.22\nrun: sed -i s/https:/http:/ /etc/apk/repositories\n", sites=False))  # the test's site has no certificate
        for n, (r, c, want) in many.items(): good(n, build(n, r)); check("works", sh(n, c), want)
    check("remove", [box("images", "remove", "test-app").returncode, box("images", "remove", "test-app").returncode], [0, 1])
    check("nothing is left of the builds", os.listdir("/var/lib/box/builds"), [])
finally:
    for i in json.loads(box("images", "--json").stdout):
        if i["name"].startswith("test-"): box("images", "remove", i["name"])
    mirror.terminate(); mirror.wait(); dns.kill(); planted.unlink(); shutil.rmtree(W, ignore_errors=True); CONF.unlink(missing_ok=True)
    if HAD: HAD.rename(CONF)
print(f"\n{passed} passed, {failed} failed"); sys.exit(failed > 0)
