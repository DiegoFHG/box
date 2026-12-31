"""Just enough of PostgreSQL's protocol to run one query: pg.py PORT SQL"""
import socket, struct, sys, time
def query(port, sql):
    s = socket.create_connection(("127.0.0.1", port), 3); s.settimeout(5); f = s.makefile("rb")
    m = struct.pack("!i", 196608) + b"user\0postgres\0\0"; s.sendall(struct.pack("!i", len(m) + 4) + m)
    rows, sent = [], False
    while True:
        k = f.read(1)
        if not k: raise ConnectionError("closed")
        b = f.read(struct.unpack("!i", f.read(4))[0] - 4)
        if k == b"E": raise RuntimeError(b)
        if k == b"D": rows.append(b[6:].decode())
        if k == b"Z":
            if sent: return rows
            q = sql.encode() + b"\0"; s.sendall(b"Q" + struct.pack("!i", len(q) + 4) + q); sent = True
for i in range(60):
    try: print(*query(int(sys.argv[1]), sys.argv[2])); break
    except (OSError, RuntimeError): time.sleep(.3)
else: sys.exit("no answer")
