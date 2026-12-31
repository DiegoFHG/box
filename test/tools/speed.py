"""Times a few kinds of work inside a sandbox, for speed.sh. Prints one line for each: name, milliseconds."""
import hashlib, os, sqlite3, subprocess, sys, time


def calculation():
    hashlib.pbkdf2_hmac("sha256", b"x", b"y", 1_000_000)


def system_calls():
    for _ in range(300_000):
        os.getppid()


def small_files():
    for i in range(3000):
        with open(f"/tmp/f{i}", "w") as f:
            f.write("x" * 1000)
    for i in range(3000):
        with open(f"/tmp/f{i}") as f:
            f.read()
        os.unlink(f"/tmp/f{i}")


def messages():
    """Two processes that wait for each other, as a database and its client do."""
    a, b = os.pipe(), os.pipe()
    if os.fork() == 0:
        for _ in range(10_000):
            os.read(a[0], 1)
            os.write(b[1], b"x")
        os._exit(0)
    for _ in range(10_000):
        os.write(a[1], b"x")
        os.read(b[0], 1)
    os.wait()


def programs():
    for _ in range(50):
        subprocess.run(["/bin/true"], check=True)


def imports():
    for _ in range(3):
        subprocess.run([sys.executable, "-c", "import asyncio, http.client, json, email, sqlite3, unittest.mock, xml.dom.minidom"], check=True)


def database():
    db = sqlite3.connect("/tmp/db")
    db.execute("create table t(a integer primary key, b text)")
    for i in range(1000):
        with db:
            db.execute("insert into t values (?, ?)", (i, "x" * 100))
    db.close()
    os.unlink("/tmp/db")


for work in (calculation, system_calls, small_files, messages, programs, imports, database):
    start = time.perf_counter()
    work()
    print(work.__name__, round((time.perf_counter() - start) * 1000, 1), flush=True)
