"""A package index for the tests, at 1.1.1.1:80, which fakedns calls good.test-site.com. Sandboxes reach it through the
real firewall, because it listens in a network namespace of its own. It serves the folder given, and asks the real
indexes for anything else: mirror.py FOLDER. As a proxy it does the same for apt, with FOLDER/http/HOST/PATH."""
import http.server, os, pathlib, signal, socket, subprocess, sys, urllib.request

HERE, NAME = "http://good.test-site.com", "boxmirror"
FOLDER = pathlib.Path(sys.argv[1])
sh = lambda c: subprocess.run(c, shell=True, check=True)
subprocess.run(f"ip netns del {NAME}; ip link del boxmirror0", shell=True, stderr=subprocess.DEVNULL)
sh(f"ip netns add {NAME} && ip link add boxmirror0 type veth peer name eth0 netns {NAME} && ip addr add 198.18.77.1/30 dev boxmirror0 && ip link set boxmirror0 up"
   f" && ip -n {NAME} addr add 198.18.77.2/30 dev eth0 && ip -n {NAME} link set eth0 up && ip -n {NAME} link set lo up && ip -n {NAME} addr add 1.1.1.1/32 dev lo"
   f" && ip -n {NAME} route add default via 198.18.77.1 && ip route add 1.1.1.1/32 via 198.18.77.2")
own, there = os.open("/proc/self/ns/net", os.O_RDONLY), os.open(f"/run/netns/{NAME}", os.O_RDONLY)
os.setns(there); s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen(64); os.setns(own)


class Index(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0].strip("/")
        local = FOLDER / path
        kind = "text/html"
        try:
            proxied = FOLDER / "http" / self.path[7:]
            if self.path.startswith("http://") and proxied.is_file():
                body = proxied.read_bytes()
            elif self.path.startswith("http://"):  # as a proxy, for apt and apk
                site = self.path if "ubuntu.com/" in self.path else self.path.replace("http://", "https://", 1)
                body = urllib.request.urlopen(urllib.request.Request(site, headers={"User-Agent": self.headers["User-Agent"]}), timeout=60).read()
            elif local.is_dir():
                body = "".join(f'<a href="{HERE}/{path}/{f.name}">{f.name}</a><br>' for f in local.iterdir()).encode()
            elif local.is_file():
                body = local.read_bytes()
            elif path.startswith(("simple/", "files/")):
                url = "https://pypi.org/" + path + "/" if path.startswith("simple/") else "https://files.pythonhosted.org/" + path[6:]
                body = urllib.request.urlopen(url, timeout=60).read()
                if path.startswith("simple/"):
                    body = body.replace(b"https://files.pythonhosted.org/", f"{HERE}/files/".encode())
            else:
                r = urllib.request.urlopen("https://registry.npmjs.org/" + self.path.lstrip("/"), timeout=60)
                body = r.read()
                if "json" in r.headers["content-type"]:
                    body, kind = body.replace(b"https://registry.npmjs.org/", f"{HERE}/".encode()), "application/json"
            self.send_response(200)
        except Exception as e:
            body = str(e).encode(); self.send_response(404)
        self.send_header("content-type", kind); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *_): pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Index, bind_and_activate=False)
server.socket.close(); server.socket = s
signal.signal(signal.SIGTERM, lambda *_: sys.exit())
print("ready", flush=True)
try:
    server.serve_forever()
finally:
    subprocess.run(f"ip netns del {NAME}; ip link del boxmirror0", shell=True, stderr=subprocess.DEVNULL)
