"""A website for the tests that wants a key: https on port 443 at 1.1.1.1, which fakedns calls good.test-site.com, and at
9.9.9.9, which is other.test-site.com. It listens in a network namespace of its own, so sandboxes and box reach it as they
would the internet. It repeats what it gets, and writes that to FOLDER/seen: keyhost.py FOLDER. FOLDER/ca.pem vouches for it.
It is also dynamodb.eu-west-1.amazonaws.com, and checks Amazon's signatures with the keys in FOLDER/aws (id, key, token). With
the program versitygw in $VERSITYGW, that one answers as s3.eu-west-1.amazonaws.com, at 5.5.5.5. It hands out tokens as OAuth 2
describes, to those who show what is in FOLDER/client or sign with FOLDER/public.pem or public2.pem, also as oauth2.googleapis.com.
With the program fake-gcs-server in $FAKEGCS, that one answers as storage.googleapis.com, for those who have such a token."""
import base64, gzip, hashlib, hmac, http.client, re, urllib.parse, http.server, json, os, pathlib, signal, socket, ssl, subprocess, sys, threading, time

NAME = "boxkeys"
W = pathlib.Path(sys.argv[1])
sh = lambda c: subprocess.run(c, shell=True, check=True, capture_output=True)
sh(f"""cd {W} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca -addext keyUsage=critical,keyCertSign
for h in good.test-site.com other.test-site.com; do
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $h.key -out $h.csr -subj /CN=$h
echo "subjectAltName=DNS:$h,DNS:dynamodb.eu-west-1.amazonaws.com,DNS:oauth2.googleapis.com,DNS:storage.googleapis.com,DNS:s3.eu-west-1.amazonaws.com,DNS:*.s3.eu-west-1.amazonaws.com" >$h.ext; openssl x509 -req -in $h.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile $h.ext -out $h.pem; done""")
clear = lambda: subprocess.run(f"ip netns del {NAME}; ip link del boxkeys0", shell=True, stderr=subprocess.DEVNULL)
clear()
sh(f"ip netns add {NAME} && ip link add boxkeys0 type veth peer name eth0 netns {NAME} && ip addr add 198.18.77.1/30 dev boxkeys0 && ip link set boxkeys0 up"
   f" && ip -n {NAME} addr add 198.18.77.2/30 dev eth0 && ip -n {NAME} link set eth0 up && ip -n {NAME} link set lo up && ip -n {NAME} addr add 1.1.1.1/32 dev lo && ip -n {NAME} addr add 9.9.9.9/32 dev lo && ip -n {NAME} addr add 5.5.5.5/32 dev lo"
   f" && ip -n {NAME} route add default via 198.18.77.1 && ip route add 1.1.1.1/32 via 198.18.77.2 && ip route add 9.9.9.9/32 via 198.18.77.2 && ip route add 5.5.5.5/32 via 198.18.77.2")


def signed(r, body):
    """Whether Amazon would accept this request, worked out from its description of version 4 signatures."""
    if not (m := re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d+)/([^/]+)/([^/]+)/aws4_request, *SignedHeaders=([^,]+), *Signature=(\w+)", r.headers.get("authorization", ""))):
        return "not signed"
    name, key, token = (W / "aws").read_text().split("\n")[:3]
    who, day, region, service, names, signature = m.groups()
    mac = lambda k, t: hmac.new(k, t.encode(), hashlib.sha256).digest()
    path, _, query = r.path.partition("?")
    lines = [r.command, urllib.parse.quote(path, safe="/-_.~"), "&".join(sorted(query.split("&")))] + [f"{n}:{' '.join(r.headers[n].split())}" for n in names.split(";")] + ["", names, hashlib.sha256(body).hexdigest()]
    text = "\n".join(["AWS4-HMAC-SHA256", r.headers["x-amz-date"], f"{day}/{region}/{service}/aws4_request", hashlib.sha256("\n".join(lines).encode()).hexdigest()])
    k = ("AWS4" + key).encode()
    for part in (day, region, service, "aws4_request"): k = mac(k, part)
    right = who == name and "host" in names.split(";") and r.headers.get("x-amz-security-token", "") == token and r.headers["x-amz-date"][:8] == day and abs(time.time() - __import__("calendar").timegm(time.strptime(r.headers["x-amz-date"], "%Y%m%dT%H%M%SZ"))) < 60
    return "right" if right and mac(k, text).hex() == signature else "wrong"



decode = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
issued = set()

def claim(token):
    """Whether somebody signed this with one of the known keys, and which key they named."""
    head, body, sig = token.split("."); sig = decode(sig); h = json.loads(decode(head)); c = json.loads(decode(body))
    if h["alg"] == "ES256":  # openssl wants the two numbers in another form
        n = [int.from_bytes(sig[:32]), int.from_bytes(sig[32:])]; n = [b"\x02" + bytes([33]) + x.to_bytes(33) if x >> 255 else b"\x02" + bytes([32]) + x.to_bytes(32) for x in n]; sig = b"\x30" + bytes([len(n[0] + n[1])]) + n[0] + n[1]
    f = W / f"sig{threading.get_ident()}"; f.write_bytes(sig)
    right = c["iss"] == "robot@example.com" and subprocess.run(["openssl", "dgst", "-sha256", "-verify", W / ("public2.pem" if h["alg"] == "ES256" else "public.pem"), "-signature", f], input=f"{head}.{body}".encode(), capture_output=True).returncode == 0
    f.unlink(); return "right" if right else "wrong", h.get("kid")

def hand_out(r, body):
    """OAuth 2, and the way of apps that show a signed claim."""
    form = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}; secret, refresh = (W / "client").read_text().split("\n"); auth = r.headers.get("authorization", "")
    basic = base64.b64decode(auth[6:]).decode() if auth.startswith("Basic ") else ""
    ok = form.get("client_secret") == secret or basic == "visible-id:" + secret or form.get("refresh_token") in issued | {refresh} or "assertion" in form and claim(form["assertion"])[0] == "right"
    app = auth.startswith("Bearer ey") and claim(auth[7:])[0] == "right"
    if not ok and not app: return 401, {"error": "invalid_client"}
    a, b = ("real-access-" + os.urandom(20).hex(), "real-refresh-" + os.urandom(20).hex()); issued.update((a, b))
    return 200, {"token": a, "expires_at": "2030"} if app else {"access_token": a, "refresh_token": b, "id_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJtZSJ9.real-signature", "expires_in": 3599, "token_type": "Bearer"}


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)); check = signed(self, body) if "amazonaws" in self.headers["host"] else None; raw_body = body; body = body.decode(errors="replace")
        seen = dict(site=self.server.site, method=self.command, path=self.path, headers={k.lower(): v for k, v in self.headers.items()}, body=body, signed=check, claim=None, kid=None)
        for t in re.findall(r"(?:assertion=|^Bearer )(ey[\w.-]+)", body + "\n" + self.headers.get("authorization", ""), re.M): seen["claim"], seen["kid"] = claim(t)
        with open(W / "seen", "a") as f: f.write(json.dumps({**seen, "body": body[:2000]}) + "\n")
        if self.command == "POST" and re.search(r"/(token|access_tokens)$", self.path):
            code, answer = hand_out(self, body); answer = json.dumps(answer).encode()
            self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(answer))); self.end_headers(); self.wfile.write(answer); return
        if self.headers["host"] == "storage.googleapis.com" and store2 and self.path != "/x":
            if self.headers.get("authorization", "").removeprefix("Bearer ") not in issued: self.send_response(401); self.send_header("content-length", "0"); self.end_headers(); return
            c = http.client.HTTPConnection("127.0.0.1", 5398); c.request(self.command, self.path, body=raw_body, headers={k: v for k, v in self.headers.items()}); a = c.getresponse(); b = a.read()
            self.send_response(a.status); [self.send_header(k, v.replace("http://storage", "https://storage")) for k, v in a.getheaders() if k.lower() not in ("content-length", "transfer-encoding", "connection")]; self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        key = self.headers.get("authorization", "").removeprefix("Bearer ")
        text, extra = json.dumps(seen).encode(), {}
        path = self.path.split("?")[0]
        if path == "/early":
            self.wfile.write(f"HTTP/1.1 103 Early Hints\r\nLink: <{key}>\r\n\r\n".encode())
        if path == "/gzip":
            text, extra = gzip.compress(text), {"content-encoding": "gzip"}
        if path == "/header":
            extra = {"x-repeat": f"you sent {key}", "set-cookie": f"k={key}"}
        if path == "/away":
            self.send_response(302); self.send_header("location", "https://other.test-site.com/"); self.send_header("content-length", "0"); self.end_headers(); return
        self.send_response(200)
        for k, v in extra.items(): self.send_header(k, v)
        if path in ("/stream", "/trailer"):
            self.send_header("transfer-encoding", "chunked"); self.send_header("content-type", "text/event-stream")
            if path == "/trailer": self.send_header("trailer", "x-end")
            self.end_headers()
            chunk = lambda b: (self.wfile.write(b"%x\r\n%s\r\n" % (len(b), b)), self.wfile.flush())
            for piece in ("first ", key[:7], key[7:20], key[20:] + " x", key + key[:5]):
                if piece: chunk(piece.encode()); time.sleep(.3)
            self.wfile.write(b"0\r\n" + (f"x-end: {key}\r\n".encode() if path == "/trailer" else b"") + b"\r\n"); return
        self.send_header("content-length", str(len(text))); self.end_headers()
        if self.command != "HEAD": self.wfile.write(text)

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_TRACE = answer

    def log_message(self, *_): pass


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *_): pass


own, there = os.open("/proc/self/ns/net", os.O_RDONLY), os.open(f"/run/netns/{NAME}", os.O_RDONLY)
for site, ip, port in (("good", "1.1.1.1", 443), ("good", "1.1.1.1", 8443), ("other", "9.9.9.9", 443)):
    os.setns(there); s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(64); os.setns(own)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(W / f"{site}.test-site.com.pem", W / f"{site}.test-site.com.key")
    server = Server(("127.0.0.1", 0), Site, bind_and_activate=False)
    server.socket.close(); server.socket, server.site = c.wrap_socket(s, server_side=True, do_handshake_on_connect=False), site
    threading.Thread(target=server.serve_forever, daemon=True).start()
store = store2 = None
if os.environ.get("FAKEGCS"):
    store2 = subprocess.Popen([os.environ["FAKEGCS"], "-backend", "memory", "-scheme", "http", "-host", "127.0.0.1", "-port", "5398", "-external-url", "https://storage.googleapis.com", "-public-host", "storage.googleapis.com"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(.5)
if os.environ.get("VERSITYGW"):
    (W / "store").mkdir(); name, key = (W / "aws").read_text().split("\n")[:2]
    store = subprocess.Popen(["ip", "netns", "exec", NAME, os.environ["VERSITYGW"], "--port", "5.5.5.5:443", "--cert", W / "good.test-site.com.pem", "--key", W / "good.test-site.com.key", "--region", "eu-west-1",
        "--virtual-domain", "s3.eu-west-1.amazonaws.com", "posix", W / "store"], env={**os.environ, "ROOT_ACCESS_KEY_ID": name, "ROOT_SECRET_ACCESS_KEY": key}, stdout=open(W / "store.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(1)
signal.signal(signal.SIGTERM, lambda *_: sys.exit())
print("ready", flush=True)
try:
    signal.pause()
finally:
    if store: store.kill()
    if store2: store2.kill()
    clear()
