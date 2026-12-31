"""A website for the tests that wants a key: https on port 443 at 1.1.1.1, which fakedns calls good.test-site.com, and at
9.9.9.9, which is other.test-site.com. It listens in a network namespace of its own, so sandboxes and box reach it as they
would the internet. It repeats what it gets, and writes that to FOLDER/seen: keyhost.py FOLDER. FOLDER/ca.pem vouches for it.
It is also dynamodb.eu-west-1.amazonaws.com, and checks Amazon's signatures with the keys in FOLDER/aws (id, key, token). With
the program versitygw in $VERSITYGW, that one answers as s3.eu-west-1.amazonaws.com, at 5.5.5.5."""
import gzip, hashlib, hmac, re, urllib.parse, http.server, json, os, pathlib, signal, socket, ssl, subprocess, sys, threading, time

NAME = "boxkeys"
W = pathlib.Path(sys.argv[1])
sh = lambda c: subprocess.run(c, shell=True, check=True, capture_output=True)
sh(f"""cd {W} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca -addext keyUsage=critical,keyCertSign
for h in good.test-site.com other.test-site.com; do
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $h.key -out $h.csr -subj /CN=$h
echo "subjectAltName=DNS:$h,DNS:dynamodb.eu-west-1.amazonaws.com,DNS:s3.eu-west-1.amazonaws.com,DNS:*.s3.eu-west-1.amazonaws.com" >$h.ext; openssl x509 -req -in $h.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile $h.ext -out $h.pem; done""")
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



class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)); check = signed(self, body) if "amazonaws" in self.headers["host"] else None; body = body.decode(errors="replace")
        seen = dict(site=self.server.site, method=self.command, path=self.path, headers={k.lower(): v for k, v in self.headers.items()}, body=body, signed=check)
        with open(W / "seen", "a") as f: f.write(json.dumps({**seen, "body": body[:2000]}) + "\n")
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
store = None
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
    clear()
