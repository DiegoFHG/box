"""A small MCP client for the tests, with nothing but Python itself."""
import json, os, subprocess, threading


class App:
    def __init__(self, *command, modern=False, **options):
        self.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **options)
        self.modern, self.n, self.waiting, self.lock = modern, 0, {}, threading.Lock()
        threading.Thread(target=self.read, daemon=True).start()
        if not modern:
            self.info = self.ask("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})["result"]
            self.send({"method": "notifications/initialized"})

    def read(self):
        for line in self.p.stdout:
            m = json.loads(line)
            if m.get("id") in self.waiting:
                box = self.waiting[m["id"]]
                box["answer"] = m
                box["here"].set()
        for box in list(self.waiting.values()):
            box["here"].set()

    def send(self, m):
        with self.lock:
            self.p.stdin.write(json.dumps({"jsonrpc": "2.0", **m}).encode() + b"\n")
            self.p.stdin.flush()

    def begin(self, method, params=None):
        params = dict(params or {})
        if self.modern:  # since 2026-07-28 there is no handshake, and each request says who asks
            params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
                               "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}}
        with self.lock:
            self.n += 1
            n = self.n
        self.waiting[n] = {"here": threading.Event()}
        self.send({"id": n, "method": method, "params": params})
        return n

    def end(self, n, wait=90):
        box = self.waiting[n]
        assert box["here"].wait(wait), "no answer"
        return box.get("answer", {"error": "the server is gone"})

    def ask(self, method, params=None):
        return self.end(self.begin(method, params))

    def call(self, tool, **arguments):
        """Returns the text (read as JSON if it is), the other content, and whether it is an error."""
        a = self.ask("tools/call", {"name": tool, "arguments": arguments})
        if "result" not in a:
            return a, [], True
        c = a["result"]["content"]
        try:
            text = json.loads(c[0]["text"])
        except ValueError:
            text = c[0]["text"]
        return text, c[1:], a["result"].get("isError", False)

    def run(self, language, code, **more):
        return self.call("run_code", language=language, code=code, **more)[0]

    def close(self):
        self.p.stdin.close()
        return self.p.wait(30)
