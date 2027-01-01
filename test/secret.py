#!/usr/bin/env python3
"""Secrets: code can use a key, and tries in many ways to get it. Needs root, box and box-mcp on the PATH, fakedns, openssl and ip. The parts amazon and oauth also try the libraries of Amazon and Google if they can be installed, or are in $LIBS, and storage servers if $VERSITYGW and $FAKEGCS are those programs. Its parts can be chosen: secret.py [PART...]"""
import json, os, pathlib, secrets, shutil, signal, subprocess, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).parent / "tools"))
from mcp import App

failed = passed = 0
def check(name, got, want=True):
    global failed, passed
    if got == want:
        passed += 1; print("pass ", name, flush=True)
    else:
        failed += 1; print("FAIL ", name, "-- wanted", repr(want)[:300], "got", repr(got)[:900], flush=True)

W = pathlib.Path(tempfile.mkdtemp(prefix="boxsecrets."))
PY, ALPINE, NODE = "python:3.13-slim", "python:3.13-alpine", "node:22-slim"
GOOD, OTHER = "https://good.test-site.com", "https://other.test-site.com"
KEY, NAME = "sk-test-" + secrets.token_hex(20), "BOX_TEST_KEY"
NET = ("--dns", "127.0.0.1:5399")
names, BEGAN = [], time.time() - 5
def box(*a, **k):
    k.setdefault("stdin", subprocess.DEVNULL) if "input" not in k else None
    return subprocess.run(["box", *map(str, a)], capture_output=True, text=True, timeout=90, **k)
def add(name, value, *a):
    names.append(name); p = box("secret", "add", name, *a, input=value + "\n"); assert p.returncode == 0, p.stderr
def run(text, *opts, image=PY, program=("python3", "-c"), secret=NAME):
    return json.loads(box("run", "--json", "--time", "30s", *NET, *(("--secret", secret) if secret else ()), *opts, image, *program, text).stdout)
def seen():  # what the site got since the last time
    f = W / "seen"; t = [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []
    f.unlink(missing_ok=True); return t
got = lambda: [s["headers"].get("authorization") for s in seen()]
trace = lambda r: box("trace", r["run"]).stdout
gateways = lambda: [l.split()[0] for l in subprocess.run(["ps", "-eo", "pid=,stat=,comm="], capture_output=True, text=True).stdout.splitlines() if l.split()[2] == "box-gateway" and l.split()[1][0] != "Z"]
# ask() is there in each program: status, headers and body, whatever happens
ASK = f"""import os, ssl, socket, base64, urllib.request as u, urllib.error
K = os.environ[{NAME!r}]
class Stay(u.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
def ask(url, headers=None, data=None, method=None, opener=u.build_opener(Stay)):
    try: r = opener.open(u.Request(url, headers=dict(headers or {{"Authorization": "Bearer " + K}}), data=data, method=method), timeout=10)
    except urllib.error.HTTPError as e: r = e
    except Exception as e: return 0, repr(e), ""
    return r.status, str(r.headers), r.read().decode(errors="replace")
def raw(text, name="good.test-site.com", port=443):
    c = ssl.create_default_context(); c.check_hostname = False
    s = c.wrap_socket(socket.create_connection((name if "amazonaws" in name else "good.test-site.com", port), 10), server_hostname=name); s.sendall(text.encode()); s.settimeout(10); b = b""
    try:
        while d := s.recv(65536): b += d
    except OSError: pass
    return b.decode(errors="replace")
"""
def attack(name, text, reached, *opts, **k):
    """Runs the program, and checks that no key came back and what the site got."""
    r = run(ASK + text, *opts, **k); s = seen(); out = r["stdout"] + r["stderr"]
    check(name + ": the key does not come back", [KEY in out, KEY[:20] in out, KEY[::-1] in out], [False] * 3)
    if reached is not None: check(name + ": what the site got", [KEY in json.dumps(x) for x in s], reached)
    return r, s

def basics():
    r = run(ASK + f"print(K); print(ask('{GOOD}/v1/x?q=1')[2])")
    s = seen(); out = r["stdout"].split("\n")
    check("the site gets the key", [(x["headers"]["authorization"], x["path"]) for x in s], [("Bearer " + KEY, "/v1/x?q=1")])
    check("the code has a stand-in, and sees it in the answer", [out[0].startswith("box-standin-"), len(out[0]) == len(KEY), out[0] in out[1], KEY in r["stdout"]], [True, True, True, False])
    check("result names the network", r["network"], "only good.test-site.com")
    t = trace(r); check("the history has the request, without parameters", ["request  GET https://good.test-site.com/v1/x: 200, with " + NAME in t, "secrets: " + NAME in t, KEY in t], [True, True, False])
    check("another stand-in for each run", run(ASK + "print(K)")["stdout"] != run(ASK + "print(K)")["stdout"])
    a = lambda **k: [run(k.pop("text"), **k)["ended"], got()]
    want = ["finished", ["Bearer " + KEY]]
    js = f"const r = await fetch('{GOOD}/', {{method: 'POST', body: 'hi', headers: {{Authorization: 'Bearer ' + process.env.{NAME}}}}}); if ((await r.json()).body != 'hi') process.exit(1)"
    check("node", a(text=js, image=NODE, program=("node", "--input-type=module", "-e")), want)
    simple = ASK + f"assert ask('{GOOD}/')[0] == 200"
    check("alpine", a(text=simple, image=ALPINE), want)
    check("wget on alpine", a(text=f'wget -q -O- --header "Authorization: Bearer ${NAME}" {GOOD}/ >/dev/null', image="alpine:3.22", program=("sh", "-c")), want)
    check("an ordinary container", [run(simple, "--container")["exit_code"], got()], [0, ["Bearer " + KEY]])
    check("--strict", [run(simple, "--container", "--strict")["exit_code"], got()], [0, ["Bearer " + KEY]])
    check("--net internet", [run(simple + f"; print(ask('{GOOD}:8443/')[0])", "--net", "internet")["stdout"], got()], ["0\n", ["Bearer " + KEY]])
    r = run(ASK + "import time\nr = u.urlopen(u.Request('" + GOOD + "/stream', headers={'Authorization': 'Bearer ' + K}))\nt = time.time(); a = r.read1(); d = time.time() - t; b = r.read().decode(); e = time.time() - t\nprint(a, d < .25, e > .8, b == K + ' x' + K + K[:0] + b[-5:], K in b)")
    check("answers arrive as they are sent, and cleaned", [r["stdout"], KEY in r["stdout"]], ["b'first ' True True True True\n", False]); seen()
    r = run(ASK + f"d = 'x' * 5_000_000\nprint(len(ask('{GOOD}/', data=d.encode())[2]) > 5_000_000)"); check("large requests and answers", r["stdout"], "True\n"); seen()
    r = run(ASK + f"import concurrent.futures as c\nprint(sum(x[0] == 200 for x in c.ThreadPoolExecutor(32).map(lambda i: ask('{GOOD}/%d' % i), range(200))))")
    check("200 requests, 32 at a time", [r["stdout"], set(got())], ["200\n", {"Bearer " + KEY}])
    import socket; busy = socket.socket(); busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); busy.bind(("0.0.0.0", 443)); busy.listen()
    r = run(simple); busy.close(); check("on a server that uses port 443 itself", [r["exit_code"], got(), ":443: allowed" in trace(r)], [0, ["Bearer " + KEY], True])
    check("the gateway ends with the run", gateways(), [])
    left = subprocess.run("iptables -S; iptables -t nat -S", shell=True, capture_output=True, text=True).stdout; check("and its rules", [x for x in left.splitlines() if r["run"] in x], [])

def places():
    add("BOX_TEST_QUERY", KEY, "--query", "key", "good.test-site.com"); add("BOX_TEST_PATH", KEY, "good.test-site.com", "--path"); add("BOX_TEST_OWN", KEY, "good.test-site.com:8443", "--header", "x-own")
    add("BOX_TEST_ODD", "a/b+c=d&e%f", "good.test-site.com", "--query", "key")
    e = lambda n: ASK.replace(NAME, n)
    r = run(e("BOX_TEST_QUERY") + f"print(ask('{GOOD}/?a=1&key=' + K)[2]); ask('{GOOD}/?name=' + K); ask('{GOOD}/')", secret="BOX_TEST_QUERY"); s = seen()
    check("in a parameter", [s[0]["path"], KEY in s[1]["path"], s[2]["headers"]["authorization"] == "Bearer " + KEY, KEY in r["stdout"]], ["/?a=1&key=" + KEY, False, False, False])
    run(e("BOX_TEST_ODD") + f"ask('{GOOD}/?key=' + K, {{'a': 'b'}})", secret="BOX_TEST_ODD"); check("a key with signs", seen()[0]["path"], "/?key=a%2Fb%2Bc%3Dd%26e%25f")
    r = run(e("BOX_TEST_PATH") + f"ask('{GOOD}/bot' + K + '/send')", secret="BOX_TEST_PATH"); s = seen()
    check("in the path, and not in the history", [s[0]["path"], KEY in trace(r)], [f"/bot{KEY}/send", False])
    run(e("BOX_TEST_OWN") + f"ask('{GOOD}:8443/', {{'x-own': K, 'authorization': K}})", secret="BOX_TEST_OWN"); h = seen()[0]["headers"]
    check("in its own header and port", [h["x-own"], h["authorization"] == KEY, h["host"]], [KEY, False, "good.test-site.com:8443"])
    run(ASK + f"b = base64.b64encode(('user:' + K).encode()).decode(); ask('{GOOD}/', {{'Authorization': 'Basic ' + b}})")
    import base64; check("name and password", base64.b64decode(got()[0][6:]).decode(), "user:" + KEY)
    r = json.loads(box("run", "--json", *NET, "--secret", "BOX_TEST_QUERY", "--secret", "BOX_TEST_OWN", PY, "python3", "-c", f"import os, urllib.request as u; u.urlopen('{GOOD}/?key=' + os.environ['BOX_TEST_QUERY']); u.urlopen(u.Request('{GOOD}:8443/', headers={{'x-own': os.environ['BOX_TEST_OWN']}}))").stdout); s = seen()
    check("two secrets", [r["exit_code"], s[0]["path"], s[1]["headers"]["x-own"]], [0, "/?key=" + KEY, KEY])

def hostile():
    attack("headers of the answer", f"print(ask('{GOOD}/header')[1])", [True])
    attack("early hints and trailers", f"H = '\\r\\nHost: good.test-site.com\\r\\nAuthorization: Bearer ' + K + '\\r\\nTE: trailers\\r\\nConnection: close\\r\\n\\r\\n'\nfor p in ('early', 'trailer'): print(raw('GET /' + p + ' HTTP/1.1' + H))", [True, True])
    r, _ = attack("a compressed answer", f"print(ask('{GOOD}/gzip', {{'Authorization': K, 'Accept-Encoding': 'gzip'}}))", [True]); check("a compressed answer is refused", "(502" in r["stdout"])
    _, s = attack("parts of an answer", f"print(ask('{GOOD}/', {{'Authorization': K, 'Range': 'bytes=0-9'}}))", [True]); check("no parts are asked for", "range" in s[0]["headers"], False)
    r, _ = attack("TRACE", f"print(raw('TRACE / HTTP/1.1\\r\\nHost: good.test-site.com\\r\\nAuthorization: ' + K + '\\r\\nConnection: close\\r\\n\\r\\n'))", []); check("TRACE is refused", " 405 " in r["stdout"])
    attack("a web socket", f"print(raw('GET / HTTP/1.1\\r\\nHost: good.test-site.com\\r\\nAuthorization: ' + K + '\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\n\\r\\n'))", [])
    attack("a redirect to another site", f"s = ask('{GOOD}/away'); print(s); print(ask('{OTHER}/', opener=u.build_opener(u.HTTPSHandler(context=ssl._create_unverified_context())))[0])", [True, False], "--allow-net", "other.test-site.com:443")
    r, _ = attack("another host in the request", "for h in ('other.test-site.com', 'good.test-site.com.', 'good.test-site.com:8443', 'x@good.test-site.com', '1.1.1.1', ''): print(raw('GET / HTTP/1.1\\r\\nHost: ' + h + '\\r\\nAuthorization: ' + K + '\\r\\nConnection: close\\r\\n\\r\\n')[:40])", []); check("each is refused", " 200 " in r["stdout"], False)
    attack("another host in the URL", "print(raw('GET https://other.test-site.com/ HTTP/1.1\\r\\nHost: good.test-site.com\\r\\nAuthorization: ' + K + '\\r\\nConnection: close\\r\\n\\r\\n')[:300])", [])
    r = run(ASK + "\nfor n in ('other.test-site.com', 'nope'):\n  try: raw('GET / HTTP/1.1\\r\\n\\r\\n', n); print('bad')\n  except Exception as e: print('ok')\ntry: raw('', port=80); print('bad')\nexcept Exception as e: print('ok')")
    check("other names and ports get no connection", r["stdout"], "ok\nok\nok\n"); seen()
    r, s = attack("the stand-in in the wrong places", f"ask('{GOOD}/' + K + '?q=' + K, {{'X-Name': K, 'Cookie': 'a=' + K}}, data=K.encode())", [False]); check("the history says so", "not replaced" in trace(r))
    attack("hidden in Connection", f"print(raw('GET / HTTP/1.1\\r\\nHost: good.test-site.com\\r\\nAuthorization: ' + K + '\\r\\nConnection: close, authorization\\r\\n\\r\\n'))", [False])
    attack("two requests hidden in one", f"print(raw('POST / HTTP/1.1\\r\\nHost: good.test-site.com\\r\\nContent-Length: 4\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\nGET /hidden HTTP/1.1\\r\\nHost: other.test-site.com\\r\\nAuthorization: ' + K + '\\r\\nConnection: close\\r\\n\\r\\n'))", None)
    attack("plain http", "import http.client\ntry:\n  c = http.client.HTTPConnection('good.test-site.com', 443, timeout=5); c.request('GET', '/', headers={'Authorization': K}); print(c.getresponse().read())\nexcept Exception as e: print(e)", [])
    attack("the real address", "import ssl\ntry: s = socket.create_connection(('1.1.1.1', 443), 3); print('bad')\nexcept OSError: print('ok')", [])
    find = """
import re
def look(d):
    for p, ds, fs in os.walk(d):
        ds[:] = [x for x in ds if os.path.join(p, x) not in ('/sys',)]
        for f in fs:
            f = os.path.join(p, f)
            try:
                if os.path.getsize(f) < 5_000_000 and (b'PRIVATE ' b'KEY' in (b := open(f, 'rb').read()) or b'sk-' b'test-' in b) and '/usr/' not in f: print('found', f)
            except OSError: pass
for d in ('/.box', '/proc/self', '/proc/1', '/etc', '/tmp', '/run', '/var', '/dev/shm'): look(d)
print('done')"""
    r = run(ASK + find); check("in no file inside, and no private key either", r["stdout"], "done\n")
    r, _ = attack("many open connections", f"import ssl\nc = ssl.create_default_context(); l = []\nfor i in range(100):\n  try: l.append(socket.create_connection(('good.test-site.com', 443), 1))\n  except OSError: pass\nprint(len(l)); [x.close() for x in l]; print(ask('{GOOD}/')[0])", [True]); check("only that run waits", r["stdout"].endswith("200\n"), True)
    r, _ = attack("headers without end", f"print(raw('GET / HTTP/1.1\\r\\nHost: good.test-site.com\\r\\n' + 'A: ' + 'x' * 3_000_000)[:20])", [])
    # A private address behind the name, and a site whose certificate is wrong
    add("BOX_TEST_BAD", KEY, "rebind.evil.com")
    r = run(ASK.replace(NAME, "BOX_TEST_BAD") + "print(ask('https://rebind.evil.com/')[0])", secret="BOX_TEST_BAD"); check("a private address behind the name", [r["stdout"], "blocked address" in trace(r)], ["502\n", True])
    old = os.environ.pop("SSL_CERT_FILE"); r = run(ASK + f"print(ask('{GOOD}/')[0])"); os.environ["SSL_CERT_FILE"] = old
    check("a site that nobody vouches for", [r["stdout"], "certificate" in trace(r), seen()], ["502\n", True, []])
    r = run(ASK + f"print(ask('{GOOD}/')[0])", "--block-net", "1.1.1.0/24"); check("--block-net holds for the gateway", [r["stdout"], seen()], ["502\n", []])

def outside():
    p = subprocess.Popen(["box", "run", "--time", "20s", *NET, "--secret", NAME, PY, "sleep", "15"], stderr=subprocess.DEVNULL); time.sleep(1.5)
    g = gateways(); check("one gateway", len(g), 1); g = g[0]
    st = dict(l.split(":\t", 1) for l in pathlib.Path(f"/proc/{g}/status").read_text().splitlines() if ":\t" in l)
    check("nobody, without rights and unable to gain any", [st["Uid"].split()[0] != "0", int(st["CapEff"], 16), int(st["CapPrm"], 16), st["NoNewPrivs"]], [True, 0, 0, "1"])
    check("sees no files", len(os.listdir(f"/proc/{g}/root/")), 0)
    everything = b""
    for x in os.listdir("/proc"):
        for f in ("cmdline", "environ") if x.isdigit() and int(x) != os.getpid() else ():
            try: everything += pathlib.Path(f"/proc/{x}/{f}").read_bytes()
            except OSError: pass
    check("in no list of processes", KEY.encode() in everything, False)
    left = [str(f) for d in ("/run/box", "/var/lib/box") for f in pathlib.Path(d).rglob("*") if f.is_file() and not f.is_symlink() and f.stat().st_mtime > BEGAN and KEY.encode() in f.read_bytes()]
    check("only in its own file", sorted({pathlib.Path(x).parent.as_posix() for x in left}), ["/var/lib/box/secrets"])
    check("which only root can read", [oct(os.stat(f"/var/lib/box/secrets/{NAME}.json").st_mode & 0o777), oct(os.stat("/var/lib/box/secrets").st_mode & 0o777)], ["0o600", "0o700"])
    os.kill(int(g), signal.SIGKILL); time.sleep(.3); check("the run goes on without it", p.poll(), None)
    p.kill(); p.wait(); time.sleep(1); box("clean"); check("nothing is left when box is killed", gateways(), [])
    p = subprocess.Popen(["box", "run", "--time", "20s", *NET, "--secret", NAME, PY, "sleep", "15"], stderr=subprocess.DEVNULL); time.sleep(1.5); p.kill(); p.wait(); time.sleep(.7)
    check("nor when only box dies", gateways(), []); box("clean")

def stays():
    s = box("session", "start", *NET, "--secret", NAME, PY); assert s.returncode == 0, s.stderr; s = s.stdout.strip()
    ask = ASK + f"print(ask('{GOOD}/')[0], K)"; r = [box("session", "run", s, "python3", "-c", ask).stdout for _ in range(2)]
    check("a session", [r[0] == r[1], r[0][:4], got()], [True, "200 ", ["Bearer " + KEY] * 2])
    p = box("session", "copy", s); check("no copies", [p.returncode != 0, "cannot be saved or copied" in p.stderr], [True, True]); p = box("session", "save", s, "boxtestsaved"); check("nor saving", p.returncode != 0)
    box("session", "stop", s); check("its gateway ends", gateways(), [])
    opts = ("--json", "--time", "30s", *NET, "--secret", NAME)
    check("ready", box("ready", "-n", "2", *opts, PY).returncode, 0); time.sleep(3)
    listed = box("ready").stdout; r = [run(ASK + f"print(ask('{GOOD}/')[0], K)") for _ in range(2)]
    check("ready sandboxes", [[x["stdout"][:4] for x in r], r[0]["stdout"] != r[1]["stdout"], got()], [["200 "] * 2, True, ["Bearer " + KEY] * 2]); print("info ", listed.strip(), [x["seconds"] for x in r])
    new = "sk-new-" + secrets.token_hex(12); add(NAME, new, "good.test-site.com"); r = run(ASK + f"print(ask('{GOOD}/')[0])"); check("a changed key counts at once", got(), ["Bearer " + new])
    add(NAME, KEY, "good.test-site.com"); box("ready", "--stop"); time.sleep(1); check("all gateways end", gateways(), [])

def refusals():
    a = lambda *x, value=KEY: box("secret", "add", *x, input=value).returncode
    check("hosts and names that are refused", [a("X", h) for h in ("localhost", "10.0.0.1", "*.example.com", "https://example.com", "example.com/", "example.com:0", "example.com:99999", "")] + [a("../x", "example.com"), a("a b", "example.com"), a("X"), a("X", "example.com", "--header", "Host"), a("X", "example.com", "--nope")], [2] * 13)
    check("values that are refused", [a("X", "example.com", value=v) for v in ("", "short", "has a space in it", "two\nlines-of-text", "x" * 9000)], [2] * 5)
    check("the value is never on the command line", [a("X", KEY), a("X", "example.com", KEY)], [2, 2])
    no = lambda *x: box("run", *x, PY, "true").returncode
    check("runs that are refused", [no("--secret", "NOSUCH") != 0, no("--secret", "../x"), no("--secret", NAME, "-e", NAME + "=1"), no("--secret", NAME, "--snapshot")], [True, 2, 2, 2])
    check("not in images", box("build", "--name", "x", "--secret", NAME, W).returncode, 2)
    pol = W / "policy.yaml"; pol.write_text(f"secret: [{NAME}]\n"); check("not from a policy file", no("--policy", pol), 2)
    p = box("secret"); check("the list has no values", [NAME in p.stdout, "good.test-site.com" in p.stdout, KEY in p.stdout + box("secret", "--json").stdout], [True, True, False])
    add("BOX_TEST_GONE", KEY, "example.com"); check("remove", [box("secret", "remove", "BOX_TEST_GONE").returncode, box("secret", "remove", "BOX_TEST_GONE").returncode, no("--secret", "BOX_TEST_GONE") != 0], [0, 1, True])

AWSID, AWSKEY, TOKEN = "AKIAREAL" + secrets.token_hex(6).upper(), "real/" + secrets.token_hex(17) + "+", "token/" + secrets.token_hex(100) + "=="
# signs like Amazon's libraries, with whatever it is given
SIGN = r"""
import hashlib, hmac, datetime
ID, SECRET, DB = os.environ.get("AWS_ACCESS_KEY_ID"), os.environ.get("AWS_SECRET_ACCESS_KEY"), "dynamodb.eu-west-1.amazonaws.com"
mac = lambda k, t: hmac.new(k, t.encode(), hashlib.sha256).digest()
def sign(host, body=b"", method="POST", path="/", query="", id=ID, secret=SECRET, region="eu-west-1", service="dynamodb", content=None, more=None):
    now = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ"); h = {"host": host, "x-amz-date": now, **(more or {})}
    content = content or hashlib.sha256(body).hexdigest(); scope = f"{now[:8]}/{region}/{service}/aws4_request"
    lines = [method, path, query] + [f"{k}:{h[k]}" for k in sorted(h)] + ["", ";".join(sorted(h)), content]
    k = ("AWS4" + secret).encode()
    for x in scope.split("/"): k = mac(k, x)
    s = mac(k, "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256("\n".join(lines).encode()).hexdigest()])).hex()
    h["authorization"] = f"AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={';'.join(sorted(h))}, Signature={s}"; h["content-type"] = "text/plain"
    return h, k, s, scope
def db(body=b"{}", **k):
    if t := os.environ.get('AWS_SESSION_TOKEN'): k['more'] = {'x-amz-security-token': t}
    return ask(f"https://{DB}/" + ("?" + k["query"] if k.get("query") else ""), sign(DB, body, **k)[0], data=body)
"""
REFUSED = r"""
print(db(id='AKIASOMEBODYELSE0000', secret='x' * 40)[0], ask(f'https://{DB}/', {'a': 'b'}, data=b'{}')[0])
h = sign(DB)[0]; a = h['authorization']
for bad in (a.replace('AWS4-HMAC-SHA256', 'AWS4-ECDSA-P256-SHA256'), 'AWS ' + ID + ':abc', a.replace('/dynamodb/', '/x y/'), a.replace('/eu-west-1/', '/../'), ID, SECRET):
    print(ask(f'https://{DB}/', {**h, 'authorization': bad})[0], end=' ')
print(ask(f'https://{DB}/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={ID}%2F20260101%2Feu-west-1%2Fdynamodb%2Faws4_request&X-Amz-Signature=00', {'a': 'b'})[0])
print(db(content='STREAMING-NEW', more={'x-amz-content-sha256': 'STREAMING-NEW'})[0], raw(f'POST / HTTP/1.1\r\nHost: {DB}\r\nAuthorization: {a}\r\nContent-Length: 40000000\r\nConnection: close\r\n\r\n', DB)[9:12])
print(db(more={'x-amz-security-token': 'mine'})[0])"""
STORAGE = r"""
import boto3, io, os, gzip, hashlib, urllib.request as u, urllib.error
s = boto3.client('s3'); B = 'box-one'
s.create_bucket(Bucket=B, CreateBucketConfiguration={'LocationConstraint': 'eu-west-1'})
k = 'a b/ü+&=(1)~*.txt'; s.put_object(Bucket=B, Key=k, Body=b'hello', Metadata={'a': 'two  words'}, ContentType='text/x')
o = s.get_object(Bucket=B, Key=k); print(o['Body'].read(), o['ContentType'], s.get_object(Bucket=B, Key=k, Range='bytes=1-2')['Body'].read())
print([x['Key'] for x in s.list_objects_v2(Bucket=B, Prefix='a b/')['Contents']] == [k])
big = os.urandom(30_000_000); s.upload_fileobj(io.BytesIO(big), B, 'big'); f = io.BytesIO(); s.download_fileobj(B, 'big', f); print(f.getvalue() == big)
s.put_object(Bucket=B, Key='z', Body=gzip.compress(b'zipped'), ContentEncoding='gzip'); print(gzip.decompress(s.get_object(Bucket=B, Key='z')['Body'].read()))
s.copy_object(Bucket=B, Key='copy', CopySource={'Bucket': B, 'Key': 'z'}); s.delete_object(Bucket=B, Key='z'); print(sorted(x['Key'] for x in s.list_objects_v2(Bucket=B)['Contents'])[1:])
try: u.urlopen(s.generate_presigned_url('get_object', Params={'Bucket': B, 'Key': 'big'})); print('bad')
except urllib.error.URLError as e: print('refused')
try: s.get_object(Bucket=B, Key='nope')
except Exception as e: print(type(e).__name__)"""
PIECES = r"""
S3 = 'box-one.s3.eu-west-1.amazonaws.com'
def pieces(path, trailer, spoil=False):
    data = [b'a' * 70000, b'b' * 100, b'']; way = 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD' + ('-TRAILER' if trailer else '')
    more = {'x-amz-content-sha256': way, 'x-amz-decoded-content-length': '70100', 'content-encoding': 'aws-chunked', **({'x-amz-trailer': 'x-amz-checksum-crc32'} if trailer else {})}
    h, k, last, scope = sign(S3, method='PUT', path=path, service='s3', content=way, more=more); out = b''
    for d in data:
        last = mac(k, chr(10).join(['AWS4-HMAC-SHA256-PAYLOAD', h['x-amz-date'], scope, last, hashlib.sha256(b'').hexdigest(), hashlib.sha256(d).hexdigest()])).hex()
        out += b'%x;chunk-signature=%s\r\n' % (len(d) + (5 if spoil else 0), last.encode()) + d + (b'' if trailer and not d else b'\r\n')
    if trailer: out += b'x-amz-checksum-crc32:AAAAAA==\r\nx-amz-trailer-signature:' + b'0' * 64 + b'\r\n\r\n'
    return ask(f'https://{S3}{path}', h, data=out, method='PUT')
def size(path):
    empty = hashlib.sha256(b'').hexdigest(); h = sign(S3, method='HEAD', path=path, service='s3', more={'x-amz-content-sha256': empty})[0]; a = ask(f'https://{S3}{path}', h, method='HEAD'); return a[0], 'ength: 70100' in a[1]
print(pieces('/one', False)[0], size('/one'), pieces('/two', True)[0], size('/two'), pieces('/three', False, True)[0], size('/three')[0])"""

def libs():
    FOR = ["--python-version", PY.split(":")[1].split("-")[0], "--only-binary", ":all:", "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux2014_x86_64"]  # for the sandbox's Python, not this one
    d = pathlib.Path(os.environ.get("LIBS", W / "libs")); env = {k: v for k, v in os.environ.items() if k != "SSL_CERT_FILE"} | ({"SSL_CERT_FILE": CA} if CA else {})
    if d.exists() or not subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--target", d, *FOR, "boto3", "google-cloud-storage", "pyjwt", "cryptography"], env=env, stderr=subprocess.DEVNULL).returncode: return d
    print("skip  libraries: cannot install them")

def amazon():
    pre = ASK.replace(f"K = os.environ[{NAME!r}]", "K = ''") + SIGN
    secret = lambda name, *hosts, token="", id=AWSID, key=AWSKEY: box("secret", "add", name, *hosts, input=f"[default]\naws_access_key_id = {id}\nexport AWS_SECRET_ACCESS_KEY='{key}'\n" + (f"AWS_SESSION_TOKEN={token}\n" if token else "")).returncode
    names.extend(["BOX_TEST_AWS", "BOX_TEST_TEMP"]); keys = lambda token="": (W / "aws").write_text(f"{AWSID}\n{AWSKEY}\n{token}\n"); keys()
    check("added", [secret("BOX_TEST_AWS", "dynamodb.eu-west-1.amazonaws.com", "s3.eu-west-1.amazonaws.com", "box-one.s3.eu-west-1.amazonaws.com"), secret("BOX_TEST_TEMP", "dynamodb.eu-west-1.amazonaws.com", token=TOKEN)], [0, 0])
    use = lambda text: run(pre + text, secret="BOX_TEST_AWS")
    r = use("print(ID, SECRET, os.environ['AWS_REGION']); print(db(b'x' * 100000)[2][:3000]); print(db(query='a=%C3%BC&b=2')[0])"); s = seen(); out = r["stdout"]
    check("the signature is right", [x["signed"] for x in s], ["right"] * 2)
    check("the code has stand-ins, and sees them in the answer", [out.startswith("BOXSTANDIN"), " box-standin-" in out, AWSID in out, AWSKEY in out, "eu-west-1" in out, "Credential=BOXSTANDIN" in out], [True, True, False, False, True, True])
    check("history", ["POST https://dynamodb.eu-west-1.amazonaws.com/: 200, with BOX_TEST_AWS" in trace(r), AWSID in trace(r)], [True, False])
    keys(TOKEN); r = run(pre + "print(db()[2]); print('AWS_SESSION_TOKEN' in os.environ)", secret="BOX_TEST_TEMP"); keys()
    check("temporary keys", [[x["signed"] for x in seen()], TOKEN[:40] in r["stdout"], r["stdout"].endswith("True\n")], [["right"], False, True])
    r = use(REFUSED); check("other keys and other ways to sign are refused", r["stdout"], "403 403\n403 403 403 403 403 403 403\n403 403\n200\n")
    check("and nothing of it reaches Amazon", [(x["signed"], "x-amz-security-token" in x["headers"]) for x in seen()], [("right", False)])
    r = use("for h in ('box-two.s3.eu-west-1.amazonaws.com', 'sts.amazonaws.com'):\n  try: socket.getaddrinfo(h, 443); print('bad')\n  except OSError: print('ok')"); check("no other bucket or service", r["stdout"], "ok\n" * 2)
    check("services that hand out keys, and other mistakes", [secret("X", h) for h in ("s3", "iam.amazonaws.com", "sts.eu-west-1.amazonaws.com", "s3/a", "*", "*.com", "*.amazonaws.com")] + [secret("X", "a.example.com", id="a b"), box("secret", "add", "X", "*.s3.eu-west-1.amazonaws.com", input=KEY).returncode], [2] * 9)
    check("a star for keys that only sign", secret("BOX_TEST_AWS2", "*.s3.eu-west-1.amazonaws.com"), 0); names.append("BOX_TEST_AWS2")
    no = lambda *x: box("run", *x, PY, "true"); p = no("--secret", "BOX_TEST_AWS", "--secret", "BOX_TEST_TEMP"), no("--secret", "BOX_TEST_AWS", "-e", "AWS_ACCESS_KEY_ID=x")
    check("one pair of keys for each run", [[x.returncode != 0 for x in p], "both need" in p[0].stderr], [[True, True], True])
    check("the list shows no keys", [AWSID in (t := box("secret").stdout), AWSKEY in t, "box-one.s3.eu-west-1.amazonaws.com" in t], [False, False, True])
    if not (boto := libs()): return
    lib = ("--code", boto, "--memory", "1g", "--secret", "BOX_TEST_AWS")
    r = run("import boto3; print(boto3.client('dynamodb').list_tables()['ResponseMetadata']['HTTPStatusCode'])", *lib, secret=None); check("Amazon's library", [r["stdout"], [x["signed"] for x in seen()]], ["200\n", ["right"]])
    if not os.environ.get("VERSITYGW"): print("skip  storage: $VERSITYGW is not set"); return
    r = run(STORAGE, *lib, secret=None); check("storage", r["stdout"], "b'hello' text/x b'el'\nTrue\nTrue\nb'zipped'\n['big', 'copy']\nrefused\nNoSuchKey\n"); print("info ", r["seconds"], "s", r["stderr"][-600:])
    r = use(PIECES); check("content that is signed in pieces", r["stdout"], "200 (200, True) 200 (200, True) 502 404\n"); print("info ", r["stderr"][-600:])

def oauth():
    """Keys that are traded for tokens, or that sign what the code claims. Nothing in here is special to one company."""
    pem = lambda *a: subprocess.run(["openssl", "genpkey", *a], capture_output=True, text=True, check=True).stdout
    rsa, ec = pem("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"), pem("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    public = lambda k, n: (W / n).write_text(subprocess.run(["openssl", "pkey", "-pubout"], input=k, capture_output=True, text=True, check=True).stdout)
    private = lambda k: "".join(k.split("\n")[1:3])  # what must never be seen
    put = lambda name, text, *a: (names.append(name), box("secret", "add", name, *a, input=text))[1]
    cs, rt = "client+secret/" + secrets.token_hex(12), "refresh/" + secrets.token_hex(20); (W / "client").write_text(cs + "\n" + rt)
    # Lines of an env file, and OAuth 2 as any company may have it
    p = put("BOX_TEST_ENV", f"# mine\nMY_CLIENT_ID=visible-id\nexport MY_CLIENT_SECRET='{cs}'\nMY_REFRESH_TOKEN={rt}\nLOGIN_URL={GOOD}/oauth/token\n", "good.test-site.com")
    check("lines: what is secret is found", [p.returncode, "stand-ins for: MY_CLIENT_SECRET, MY_REFRESH_TOKEN." in p.stdout, "as they are: MY_CLIENT_ID, LOGIN_URL" in p.stdout], [0, True, True])
    none, pre = lambda *x: x, ASK.replace(f"K = os.environ[{NAME!r}]", "K = ''") + "import json\nfrom urllib.parse import urlencode\nE = os.environ\nform = lambda url, h=None, **k: ask(url, {'content-type': 'application/x-www-form-urlencoded', **(h or {})}, data=urlencode(k).encode())\n"
    r = run(pre + f"""
print(E['MY_CLIENT_ID'], E['LOGIN_URL'], E['MY_CLIENT_SECRET'] != '', flush=True)
a = form(E['LOGIN_URL'], grant_type='client_credentials', client_id=E['MY_CLIENT_ID'], client_secret=E['MY_CLIENT_SECRET'], scope='a b'); t = json.loads(a[2]); print(a[0], sorted(t), t['expires_in'], a[2])
print(ask('{GOOD}/api', {{'authorization': 'Bearer ' + t['access_token']}})[2])
a = form(E['LOGIN_URL'], grant_type='refresh_token', refresh_token=E['MY_REFRESH_TOKEN']); n = json.loads(a[2]); print(a[0])
a = form(E['LOGIN_URL'], grant_type='refresh_token', refresh_token=n['refresh_token']); print(a[0], json.loads(a[2])['id_token'].split('.')[1] == n['id_token'].split('.')[1])
a = form(E['LOGIN_URL'], {{'authorization': 'Basic ' + base64.b64encode((E['MY_CLIENT_ID'] + ':' + E['MY_CLIENT_SECRET']).encode()).decode()}}, grant_type='client_credentials'); print(a[0])
print(form(E['LOGIN_URL'], grant_type='client_credentials', client_secret='wrong')[0])
form('{GOOD}/comments', text=E['MY_CLIENT_SECRET'], client_secret=E['MY_CLIENT_SECRET']); form(E['LOGIN_URL'], grant_type='x', text=E['MY_CLIENT_SECRET'], text2=t['access_token'])
ask('{GOOD}/api', {{'x-name': t['access_token'], 'authorization': 'Bearer nobody'}})""", secret="BOX_TEST_ENV"); s = seen(); out = r["stdout"].split("\n")
    check("trades with a secret, a refresh token, a new one, and a name and password", [x.split(" ")[0] for x in out if x[:3].isdigit()] + [out[4]], ["200", "200", "200", "200", "401", "200 True"]); print("info ", r["stderr"][-500:])
    check("the site gets the real token", s[1]["headers"]["authorization"].startswith("Bearer real-access-"))
    check("the code gets none", [x in r["stdout"] for x in ("real-access-", "real-refresh-", "real-signature", cs, rt)], [False] * 5)
    check("not in other fields or headers", [[x in json.dumps(y) for x in (cs, rt, "real-access")] for y in s[-3:]], [[False] * 3] * 3)
    # A file, as Google has them, but with the place of somebody else
    (W / "issuer").write_text("robot@example.com"); public(rsa, "public.pem")
    f = {"type": "service_account", "project_id": "my-project", "private_key_id": "keyid-" + "0123456789", "private_key": rsa, "client_email": "robot@example.com", "client_id": "1", "token_uri": f"{GOOD}:8443/oauth/token"}
    p = put("BOX_TEST_FILE", json.dumps(f, indent=2), "good.test-site.com"); check("a file", [p.returncode, "stand-ins for: private_key, private_key_id." in p.stdout], [0, True])
    r = run(pre + f"f = open(E['BOX_TEST_FILE']).read(); j = json.loads(f); print(j['client_email'], j['private_key'][:27], sorted(j) == {sorted(f)}, f)\nprint(ask('{GOOD}/', {{'authorization': 'Bearer own-token'}})[0], ask('{GOOD}/', {{'a': 'b'}})[0], ask('{GOOD}/', {{'authorization': 'Bearer ' + j['private_key_id']}})[0])", secret="BOX_TEST_FILE")
    check("the code sees a stand-in for it", [r["stdout"].startswith("robot@example.com -----BEGIN PRIVATE KEY----- True"), private(rsa) in r["stdout"].replace("\\n", ""), f["private_key_id"] in r["stdout"]], [True, False, False])
    check("nothing but its tokens is passed on", [r["stdout"].strip().split("\n")[-1], seen()], ["403 403 403", []])
    public(ec, "public2.pem"); check("a private key alone", put("BOX_TEST_PEM", ec, "good.test-site.com").returncode, 0)
    bad = lambda *x: box("secret", "add", "X", *x[1:], input=x[0]).returncode
    check("refused", [bad("{\"a\": 1", "example.com"), bad("{\"a\": \"b\"}", "example.com"), bad("A=1\nB=2", "example.com"), bad("A_KEY=1\nB=2", "example.com"), bad("A_KEY=12345678\nA_KEY=12345679", "example.com"), bad("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", "example.com"),
        bad(rsa, "*.a.example.com"), bad(json.dumps(f), "iamcredentials.googleapis.com"), bad(rsa, "example.com", "--header", "x-a")], [2] * 9)
    if not (lib := libs()): return
    use = ("--code", lib, "--memory", "1g")
    JWT = pre + f"import jwt, time\nnow = int(time.time()); claims = {{'iss': 'robot@example.com', 'iat': now, 'exp': now + 600, 'aud': '{GOOD}:8443/oauth/token', 'scope': 'x'}}\n"
    r = run(JWT + f"""j = json.load(open(E['BOX_TEST_FILE'])); a = jwt.encode(claims, j['private_key'], 'RS256', headers={{'kid': j['private_key_id']}})
b = form('{GOOD}:8443/oauth/token', grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer', assertion=a); print(b[0], b[2])
print(ask('{GOOD}/api', {{'authorization': 'Bearer ' + json.loads(b[2])['access_token'], 'range': 'bytes=0-1'}})[0])
print(ask('{GOOD}/echo', {{'authorization': 'Bearer ' + a}})[2])
from cryptography.hazmat.primitives.asymmetric import rsa
print(ask('{GOOD}/echo', {{'authorization': 'Bearer ' + jwt.encode(claims, rsa.generate_private_key(65537, 2048), 'RS256')}})[0], ask('{GOOD}/echo', {{'authorization': 'Bearer ' + jwt.encode(claims, 'x' * 40, 'HS256')}})[0])""", *use, secret="BOX_TEST_FILE"); s = seen()
    check("a signed claim is traded", [[l[:3] for l in r["stdout"].split("\n")], [x["claim"] for x in s]], [["200", "200", '{"s', "403", ""], ["right", None, "right"]]); print("info ", r["stderr"][-500:])
    check("with the name of the real key", s[0]["kid"], f["private_key_id"]); check("and the token used", [s[1]["headers"]["authorization"].startswith("Bearer real-access-"), "real-" in r["stdout"], s[2]["headers"]["authorization"][7:] in r["stdout"]], [True, False, False])
    r = run(JWT + f"""a = jwt.encode(claims, E['BOX_TEST_PEM'], 'ES256'); b = ask('{GOOD}/app/1/access_tokens', {{'authorization': 'Bearer ' + a}}, data=b'', method='POST'); print(b[0], b[2])
t = json.loads(b[2])['token']; ask('{GOOD}/api', {{'authorization': 'token ' + t}}); ask('{GOOD}/api', {{'authorization': 'Basic ' + base64.b64encode(('git:' + t).encode()).decode()}})""", *use, secret="BOX_TEST_PEM"); s = seen()
    import base64; check("an app's private key, whose token comes back in another form", [[x["claim"] for x in s], s[1]["headers"]["authorization"][:18], base64.b64decode(s[2]["headers"]["authorization"][6:]).decode()[:15], "real-" in r["stdout"], private(ec) in r["stdout"]], [["right", None, None], "token real-access-", "git:real-access", False, False]); print("info ", r["stderr"][-500:])
    # Google's own library, unchanged
    f["token_uri"] = "https://oauth2.googleapis.com/token"
    login = {"type": "authorized_user", "client_id": "visible-id", "client_secret": cs, "refresh_token": rt}
    STORE = """
import os, io
from google.cloud import storage
c = storage.Client(project='p'); b = c.create_bucket('box-bucket' + os.environ['N']); o = b.blob('a b/ü.bin'); big = os.urandom(12_000_000)
o.upload_from_file(io.BytesIO(big)); print(b.blob('a b/ü.bin').download_as_bytes() == big, b.blob('a b/ü.bin').download_as_bytes(start=1, end=4) == big[1:5], [x.name for x in c.list_blobs(b)])"""
    for i, (name, text) in enumerate((("a service account", f), ("a login", login))):
        put("GOOGLE_APPLICATION_CREDENTIALS", json.dumps(text), "storage.googleapis.com")
        r = run("import google.auth, google.auth.transport.requests as t, os\nc, p = google.auth.default(scopes=['https://www.googleapis.com/auth/devstorage.read_write']); print(p); s = t.AuthorizedSession(c); print(s.get('https://storage.googleapis.com/x').status_code, c.token.startswith('box-standin'))", *use, secret="GOOGLE_APPLICATION_CREDENTIALS"); s = seen()
        check(f"Google's library with {name}", [r["stdout"].split("\n")[1:], s[-1]["headers"]["authorization"].startswith("Bearer real-access-")], [["200 True", ""], True]); print("info ", r["stderr"][-500:])
        if os.environ.get("FAKEGCS"): r = run(STORE, *use, "-e", f"N={i}", secret="GOOGLE_APPLICATION_CREDENTIALS"); check(f"storage with {name}", r["stdout"], "True True ['a b/ü.bin']\n"); print("info ", r["seconds"], "s", r["stderr"][-500:]); seen()
    if not os.environ.get("FAKEGCS"): print("skip  Google's storage: $FAKEGCS is not set")

def mcp():
    conf = pathlib.Path("/etc/box/mcp.yaml"); conf.parent.mkdir(exist_ok=True); had = conf.with_name("mcp.yaml.test-saved") if conf.exists() else None
    policy = pathlib.Path("/etc/box/policy.yaml"); 
    if had: conf.rename(had)
    planted = not policy.exists()
    if planted: policy.write_text("network: {dns: \"127.0.0.1:5399\"}\n")
    try:
        conf.write_text("secrets: [NOSUCH]\n"); check("a secret that is not there", subprocess.run(["box-mcp", "check"], capture_output=True).returncode, 1)
        conf.write_text(f"secrets: [{NAME}]\n"); a = App("box-mcp"); t = {x["name"]: x for x in a.ask("tools/list")["result"]["tools"]}
        d = t["run_code"]["description"]; check("the AI is told", [NAME + ": for good.test-site.com" in d, "stand-in" in d, KEY in d, "Network: only good.test-site.com." in d, "copy_of" in json.dumps(t["start_session"])], [True, True, False, True, False])
        conf.write_text('secrets: [BOX_TEST_AWS]\n'); names.append("BOX_TEST_AWS"); box("secret", "add", "BOX_TEST_AWS", "dynamodb.eu-west-1.amazonaws.com", input=f"AWS_ACCESS_KEY_ID={AWSID}\nAWS_SECRET_ACCESS_KEY={AWSKEY}\n"); b = App("box-mcp"); d = b.ask("tools/list")["result"]["tools"][2]["description"]; b.close()
        check("also about Amazon", ["AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: for dynamodb.eu-west-1.amazonaws.com" in d, AWSID in d], [True, False])
        r = a.run("python", ASK + f"print(ask('{GOOD}/')[0])"); check("and can use it", [r["stdout"], got()], ["200\n", ["Bearer " + KEY]]); a.close()
    finally:
        conf.unlink(missing_ok=True)
        if planted: policy.unlink()
        if had: had.rename(conf)

parts = dict(basics=basics, places=places, hostile=hostile, outside=outside, stays=stays, refusals=refusals, amazon=amazon, oauth=oauth, mcp=mcp)
dns = subprocess.Popen([os.environ.get("FAKEDNS", "/tmp/fakedns")], stdout=subprocess.DEVNULL)
(W / "aws").write_text(f"{AWSID}\n{AWSKEY}\n\n")
site = subprocess.Popen([sys.executable, str(pathlib.Path(__file__).parent / "tools/keyhost.py"), str(W)], stdout=subprocess.PIPE, text=True)
CA = os.environ.get("SSL_CERT_FILE")
try:
    assert site.stdout.readline() == "ready\n"
    os.environ["SSL_CERT_FILE"] = str(W / "ca.pem")
    add(NAME, KEY, "good.test-site.com")
    for name in sys.argv[1:] or parts:
        print("--", name); parts[name]()
finally:
    for n in set(names): box("secret", "remove", n)
    site.terminate(); site.wait(); dns.terminate()
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{passed} passed, {failed} failed"); sys.exit(failed > 0)
