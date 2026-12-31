"""A website for the tests that wants a key: https on port 443 at 1.1.1.1, which fakedns calls good.test-site.com, and at
9.9.9.9, which is other.test-site.com. It listens in a network namespace of its own, so sandboxes and box reach it as they
would the internet. It repeats what it gets, and writes that to FOLDER/seen: keyhost.py FOLDER. FOLDER/ca.pem vouches for it."""
import gzip, http.server, json, os, pathlib, signal, socket, ssl, subprocess, sys, threading, time

NAME = "boxkeys"
W = pathlib.Path(sys.argv[1])
sh = lambda c: subprocess.run(c, shell=True, check=True, capture_output=True)
sh(f"""cd {W} && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=test-ca -addext keyUsage=critical,keyCertSign
for h in good.test-site.com other.test-site.com; do
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $h.key -out $h.csr -subj /CN=$h
echo subjectAltName=DNS:$h >$h.ext; openssl x509 -req -in $h.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile $h.ext -out $h.pem; done""")
clear = lambda: subprocess.run(f"ip netns del {NAME}; ip link del boxkeys0", shell=True, stderr=subprocess.DEVNULL)
clear()
sh(f"ip netns add {NAME} && ip link add boxkeys0 type veth peer name eth0 netns {NAME} && ip addr add 198.18.77.1/30 dev boxkeys0 && ip link set boxkeys0 up"
   f" && ip -n {NAME} addr add 198.18.77.2/30 dev eth0 && ip -n {NAME} link set eth0 up && ip -n {NAME} link set lo up && ip -n {NAME} addr add 1.1.1.1/32 dev lo && ip -n {NAME} addr add 9.9.9.9/32 dev lo"
   f" && ip -n {NAME} route add default via 198.18.77.1 && ip route add 1.1.1.1/32 via 198.18.77.2 && ip route add 9.9.9.9/32 via 198.18.77.2")


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode(errors="replace")
        seen = dict(site=self.server.site, method=self.command, path=self.path, headers={k.lower(): v for k, v in self.headers.items()}, body=body)
        with open(W / "seen", "a") as f: f.write(json.dumps(seen) + "\n")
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
signal.signal(signal.SIGTERM, lambda *_: sys.exit())
print("ready", flush=True)
try:
    signal.pause()
finally:
    clear()
