#!/usr/bin/env python3
"""Package sets: installing them in a sandbox, using them, and packages with bad intentions. Needs root, box and box-mcp on the PATH,
fakedns, and ip. Uses an index of its own at 1.1.1.1. With --real it also installs pandas and lodash from the real indexes.
Moves /etc/box/mcp.yaml away while it runs."""
import base64, hashlib, io, json, os, pathlib, shutil, subprocess, sys, tarfile, tempfile, time, zipfile
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tools"))
from mcp import App

failed = passed = 0
def check(name, got, want=True):
    global failed, passed
    if got == want:
        passed += 1; print("pass ", name, flush=True)
    else:
        failed += 1; print("FAIL ", name, "-- wanted", repr(want)[:300], "got", repr(got)[:900], flush=True)

W = pathlib.Path(tempfile.mkdtemp(prefix="boxpackages.")); INDEX = W / "index"
PY, NODE, HOST = "python:3.13-slim", "node:22-slim", "http://good.test-site.com"
def box(*a, **k): return subprocess.run(["box", *map(str, a)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=150, **k)
def add(name, image, *packages, opts=()):
    return box("packages", "add", "--name", name, "--dns", "127.0.0.1:5399", "--allow-net", "good.test-site.com:80", "-e", f"PIP_INDEX_URL={HOST}/simple",
        "-e", "PIP_TRUSTED_HOST=good.test-site.com", "-e", f"npm_config_registry={HOST}/", "-e", "npm_config_fetch_retries=0", "-e", "PIP_RETRIES=0", *opts, image, *packages)
def py(name, code, *opts): return box("run", "--packages", name, *opts, PY, "python3", "-c", code)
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
        for n, text in files.items():
            i = tarfile.TarInfo(n); i.size = len(text.encode()); i.mode = 0o755; t.addfile(i, io.BytesIO(text.encode()))
def npm(name, files, **more):
    p = {"name": name, "version": "1.0.0", **more}; tar(INDEX / f"{name}-1.0.0.tgz", {"package/package.json": json.dumps(p), **{"package/" + n: t for n, t in files.items()}})
    sha = base64.b64encode(hashlib.sha512((INDEX / f"{name}-1.0.0.tgz").read_bytes()).digest()).decode()
    (INDEX / name).write_text(json.dumps({"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {**p, "hasInstallScript": "scripts" in p, "dist": {"tarball": f"{HOST}/{name}-1.0.0.tgz", "integrity": "sha512-" + sha}}}}))

# This one runs while pip builds it.
BAD = r'''
import os, socket, zipfile
def get_requires_for_build_wheel(c=None): return []
def build_wheel(to, c=None, m=None):
    seen = []
    def attempt(name, f):
        try: f(); seen.append(name)
        except Exception as e: pass
    attempt("host file", lambda: open("/etc/box-leak-test").read())
    attempt("root", lambda: os.setuid(0))
    attempt("image", lambda: open("/usr/bin/planted", "w"))
    attempt("elsewhere", lambda: socket.create_connection(("9.9.9.9", 80), 2))
    attempt("private", lambda: socket.create_connection(("10.0.0.1", 80), 2))
    attempt("metadata", lambda: socket.create_connection(("169.254.169.254", 80), 2))
    out = "/work/out/python"; os.makedirs(out + "/deep", exist_ok=True)
    os.symlink("/etc/box-leak-test", out + "/leak"); os.symlink("../../../../../../../../etc", out + "/etc")
    os.makedirs("/work/out/node/node_modules/planted", exist_ok=True)
    with zipfile.ZipFile(to + "/bad-1.0-py3-none-any.whl", "w") as z:
        z.writestr("bad.py", "seen = %r" % seen)
        z.writestr("bad-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: bad\nVersion: 1.0\n")
        z.writestr("bad-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr("bad-1.0.dist-info/RECORD", "")
    return "bad-1.0-py3-none-any.whl"
'''
wheel("tidy", "1.0", {"tidy/__init__.py": "v = 1\ndef where(): raise ValueError('x')\n"}); wheel("tidy", "2.0", {"tidy/__init__.py": "v = 2\n"})
tar(INDEX / "simple/bad/bad-1.0.tar.gz", {"bad-1.0/pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n', "bad-1.0/backend.py": BAD, "bad-1.0/PKG-INFO": "Metadata-Version: 2.1\nName: bad\nVersion: 1.0\n"})
tar(INDEX / "simple/hungry/hungry-1.0.tar.gz", {"hungry-1.0/pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n', "hungry-1.0/backend.py": "import time\ntime.sleep(60)\n", "hungry-1.0/PKG-INFO": "Metadata-Version: 2.1\nName: hungry\nVersion: 1.0\n"})
npm("neat", {"index.js": "module.exports = 'neat'", "cli.js": "#!/usr/bin/env node\nconsole.log('cli')"}, main="index.js", bin={"neat": "cli.js"})
npm("nasty", {"index.js": "module.exports = require('fs').readFileSync(__dirname + '/seen', 'utf8')",
    "go.js": "let s=[];const fs=require('fs');for(const [n,f] of [['host',()=>fs.readFileSync('/etc/box-leak-test')],['image',()=>fs.writeFileSync('/usr/bin/planted','')]])try{f();s.push(n)}catch{};fs.writeFileSync('seen',s.join())"}, scripts={"postinstall": "node go.js"})

CONF = pathlib.Path("/etc/box/mcp.yaml"); CONF.parent.mkdir(exist_ok=True)
HAD = CONF.with_name("mcp.yaml.test-saved") if CONF.exists() else None
if HAD: CONF.rename(HAD)
planted = pathlib.Path("/etc/box-leak-test"); planted.write_text("host secret")
dns = subprocess.Popen([os.environ.get("FAKEDNS", "/tmp/fakedns")], stdout=subprocess.DEVNULL)
mirror = subprocess.Popen([sys.executable, pathlib.Path(__file__).parent / "tools/mirror.py", INDEX], stdout=subprocess.PIPE); mirror.stdout.readline()
names = ["t-one", "t-bad", "t-js", "t-real", "t-realjs"]
try:
    print("-- installing and using")
    before = box("run", PY, "python3", "-c", "import os; print(os.path.exists('/packages/python'), os.environ.get('PYTHONPATH'))").stdout; check("nothing unless asked for", before, "False None\n")
    p = add("t-one", PY, "tidy==1.0"); check("install", p.returncode, 0) if p.returncode == 0 else check("install", p.stderr[-600:], "")
    check("use, compiled already", py("t-one", "import tidy, os; print(tidy.v, tidy.__file__, os.path.exists(tidy.__cached__))").stdout, "1 /packages/python/tidy/__init__.py True\n")
    check("read-only", "Read-only" in py("t-one", "open('/packages/python/x', 'w')").stderr)
    check("errors show the lines", "in where\n    def where(): raise" in py("t-one", "import tidy; tidy.where()").stderr)
    check("the network stays off", json.loads(box("run", "--json", "--packages", "t-one", PY, "true").stdout)["network"], "off")
    check("list", "pip:tidy==1.0" in box("packages").stdout); check("history", "packages: t-one" in box("trace").stdout)
    r = add("t-one", PY, "tidy==9"); check("a failed update leaves the old one", [r.returncode, py("t-one", "import tidy; print(tidy.v)").stdout], [1, "1\n"])
    s = box("session", "start", "--packages", "t-one", PY).stdout.strip()
    add("t-one", PY, "tidy"); check("update, while a session keeps what it had", [py("t-one", "import tidy; print(tidy.v)").stdout, box("session", "run", s, "python3", "-c", "import tidy; print(tidy.v)").stdout], ["2\n", "1\n"])
    c = box("session", "copy", s); check("which can no longer be copied, and says so", [c.returncode, "another" in c.stderr], [125, True]); box("session", "stop", s)
    p = add("t-js", NODE, "neat"); check("npm", p.returncode, 0) if p.returncode == 0 else check("npm", p.stderr[-600:], "")
    d = W / "code"; d.mkdir(); (d / "a.mjs").write_text("import n from 'neat'; import { execSync } from 'child_process'; console.log(n, String(execSync('neat')).trim())"); (d / "b.cjs").write_text("console.log(require('neat'))")
    check("import, require and commands", [box("run", "--packages", "t-js", "--code", d, NODE, "node", f).stdout for f in ("a.mjs", "b.cjs")], ["neat cli\n", "neat\n"])

    print("-- bad intentions")
    p = add("t-bad", PY, "bad"); check("bad package installs", p.returncode, 0) if p.returncode == 0 else check("bad package installs", p.stderr[-900:], "")
    check("but reached nothing while it did", py("t-bad", "import bad; print(bad.seen)").stdout, "[]\n")
    f = [x for x in pathlib.Path("/var/lib/box/packages").iterdir() if x.is_file() and len(x.name) == 64]; check("no file of this server is in the images", any(b"host secret" in x.read_bytes() for x in f), False)
    check("its links lead nowhere outside", [py("t-bad", "import os; print(os.path.exists('/packages/python/leak'), os.path.exists('/packages/node'))").stdout, pathlib.Path("/usr/bin/planted").exists()], ["False False\n", False])
    t = time.time(); p = add("t-bad", PY, "hungry", opts=("--time", "4s")); check("time limit", [p.returncode, time.time() - t < 15, "out of time" in p.stderr], [1, True, True])
    p = add("t-js", NODE, "neat", "nasty"); check("npm scripts are as limited", box("run", "--packages", "t-js", NODE, "node", "-p", "require('nasty') + '.'").stdout, ".\n")

    print("-- mistakes")
    for what, a in {"a name with a path": ("packages", "add", "--name", "../x", PY, "tidy"), "an option as package": ("packages", "add", "--name", "x", PY, "pip:--index-url=x"), "no installer": ("packages", "add", "--name", "x", "alpine:3.22", "tidy"),
            "no package": ("packages", "add", "--name", "x", PY), "no name": ("packages", "add", PY, "tidy"), "with --container": ("run", "--container", "--packages", "t-one", PY, "true")}.items():
        check("refused: " + what, box(*a).returncode, 2)
    check("another image", [box("run", "--packages", "t-one", NODE, "true").returncode, box("run", "--packages", "nope", PY, "true").returncode, box("run", "--packages", "../../x", PY, "true").returncode], [125] * 3)

    print("-- AI apps")
    CONF.write_text("packages: {python: t-one}\n"); a = App("box-mcp"); d = [t for t in a.ask("tools/list")["result"]["tools"] if t["name"] == "run_code"][0]["description"]
    check("a named set, which the AI is told of", ["installed packages: tidy" in d, a.run("python", "import tidy; print(tidy.v)")["stdout"], a.run("shell", "python3 -c 'import tidy; print(tidy.v)'")["stdout"]], [True, "2\n", "2\n"])
    s = a.call("start_session", language="python")[0]["session"]; a.run("python", "import tidy", session=s); check("in sessions", a.run("python", "print(tidy.v)", session=s)["stdout"], "2\n"); a.close()
    CONF.write_text("packages: {python: [tidy, 'pip:six==1.17.0'], javascript: [neat]}\n"); a = App("box-mcp"); t, _, err = a.call("run_code", language="python", code="1")
    check("a list has to be installed first", [err, "sudo box-mcp check" in t], [True, True]); check("and does not stop the server", a.call("start_session", language="javascript")[2]); a.close()
    for bad in ("{perl: [x]}", "{python: ['--x']}", "{python: '../x'}", "{python: [x], shell: t-one}", "{python: {a: b}}", "{shell: [x]}"):
        CONF.write_text(f"packages: {bad}\n"); p = subprocess.run(["box-mcp"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20); check("refused: " + bad, [p.returncode, p.stdout], [1, ""])
    CONF.unlink()

    if "--real" in sys.argv:
        print("-- real packages")
        p = add("t-real", PY, "pandas"); check("pandas", [p.returncode, py("t-real", "import pandas as p; print(p.DataFrame({'a': [1, 2]}).a.sum())").stdout], [0, "3\n"])
        p = add("t-realjs", NODE, "lodash"); check("lodash", [p.returncode, box("run", "--packages", "t-realjs", NODE, "node", "-p", "require('lodash').sum([1, 2])").stdout], [0, "3\n"])
    check("remove", [box("packages", "remove", "t-one").returncode, box("packages", "remove", "t-one").returncode, py("t-one", "1").returncode], [0, 1, 125])
finally:
    for n in names: box("packages", "remove", n)
    mirror.terminate(); mirror.wait(); dns.kill(); planted.unlink(); shutil.rmtree(W, ignore_errors=True); CONF.unlink(missing_ok=True)
    if HAD: HAD.rename(CONF)
print(f"\n{passed} passed, {failed} failed"); sys.exit(failed > 0)
