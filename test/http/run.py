# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Builds the server test program, starts it hidden and throws everything at it."""
import atexit, ctypes, http.client, json, os, shutil, socket, statistics, subprocess, sys, threading, time
from ctypes import wintypes

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
exe = os.path.join(here, "httptest.exe")
hidden = subprocess.CREATE_NO_WINDOW
sys.stdout.reconfigure(encoding="utf-8")
bad = []


def check(name, ok, note=""):
    print(("ok   " if ok else "FAIL ") + name + (" " + note if note else ""), flush=True)
    if not ok:
        bad.append(name)


for f in ("mem.kry", "win.kry", "json.kry", "http.kry"):
    shutil.copy(os.path.join(root, "src", f), os.path.join(here, "src", f))
subprocess.run([os.environ.get("KRYOS") or os.path.join(root, "kryos", "bin", "kryos.exe"), "build", ".", "-o", exe], cwd=here, check=True)
server = subprocess.Popen([exe], stdout=subprocess.PIPE, text=True, creationflags=hidden)
atexit.register(lambda: server.poll() is None and server.kill())
port_text, url = server.stdout.readline().split()
port = int(port_text)
started = time.time()
host = "127.0.0.1:%d" % port
old_code = url.split("#c=")[1]


def raw(data, limit=15, chunk=None, gap=0.0):
    """Sends bytes, returns everything that comes back until the server closes or goes quiet."""
    s = socket.create_connection(("127.0.0.1", port), timeout=limit)
    got = b""
    try:
        if chunk:
            for i in range(0, len(data), chunk):
                s.sendall(data[i:i + chunk])
                time.sleep(gap)
        else:
            s.sendall(data)
        while True:
            b = s.recv(65536)
            if not b:
                break
            got += b
            head, sep, body = got.partition(b"\r\n\r\n")
            if sep:
                n = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
                if len(body) >= n:
                    break
    except OSError:
        pass
    finally:
        s.close()
    return got


def req(method="GET", path="/", headers=None, body=b"", hosts=(host,), version="HTTP/1.1"):
    lines = ["%s %s %s" % (method, path, version)] + ["Host: " + h for h in hosts]
    lines += ["%s: %s" % kv for kv in (headers or [])]
    if body:
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def ask(*a, **k):
    got = raw(req(*a, **k))
    head, _, body = got.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/1.1 ") else 0
    return status, head.decode("latin-1"), body


def hello(code):
    status, _, body = ask("POST", "/api/hello", body=json.dumps({"code": code}).encode())
    return status, json.loads(body or b"{}")


key = hello(old_code)[1].get("key", "")
check("code gives the key", len(key) == 64)
status, body = hello(old_code)
check("used code refused", status == 403 and "error" in body)
K = [("X-Knet-Key", key)]


def fresh_code():
    _, _, body = ask("GET", "/api/newcode", headers=K)
    return json.loads(body)["url"].split("#c=")[1]


first = fresh_code()
second = fresh_code()
check("a newer code retires the older", hello(first)[0] == 403)
check("wrong codes refused", all(hello(c)[0] == 403 for c in ["", "0" * 32, second[:-1], second + "0"]))
check("hello with junk", ask("POST", "/api/hello", body=b"{{{")[0] == 403 and ask("POST", "/api/hello")[0] == 403)
check("the code still works after wrong guesses", hello(second)[0] == 200)

# What a browser gets: nothing to show, nothing to run, nothing to put in a frame, and no file whatever it asks for.
status, head, body = ask("GET", "/api/state", headers=K)
for want in ["Content-Security-Policy: default-src 'none'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
             "Referrer-Policy: no-referrer", "Cross-Origin-Resource-Policy: same-origin", "Cache-Control: no-store", "Content-Type: application/json"]:
    check("header " + want, want in head and want in ask("GET", "/")[1])
tries = ["/", "/index.html", "/app.css", "/app.js", "/favicon.ico", "/run.py", "/src/main.kry", "/httptest.exe", "/../run.py", "/..%2frun.py", "/%2e%2e/run.py", "/..\\run.py", "//run.py",
         "/" + here.replace("\\", "/") + "/run.py", "/con", "/api", "/API/state", "/api/../run.py", "/%61pi/state", "/a" * 150]
got = [(m, t, ask(m, t, headers=K)) for t in tries for m in ("GET", "HEAD", "POST")]
odd = [(m, t, s) for m, t, (s, h, b) in got if s not in (400, 404) or not json.loads(b)["error"].endswith(".") or "application/json" not in h]
check("%d addresses that are not the window's questions: a sentence and nothing else" % len(tries), not odd, repr(odd))

# Who may ask.
check("missing key", ask("GET", "/api/state")[0] == 403)
check("wrong key", ask("GET", "/api/state", headers=[("X-Knet-Key", "0" * 64)])[0] == 403 and ask("GET", "/api/state", headers=[("X-Knet-Key", key[:-1])])[0] == 403)
check("right key", ask("GET", "/api/state", headers=K)[0] == 200)
for hosts in [(), ("localhost:%d" % port,), ("127.0.0.1",), ("127.0.0.1:%d" % (port + 1),), ("evil.example:%d" % port,), (host, host), (host + ".",), ("[::1]:%d" % port,)]:
    s = ask("GET", "/api/state", headers=K, hosts=hosts)[0]
    check("Host %r refused" % (hosts,), s in (400, 403), str(s))
check("Host checked everywhere", ask("GET", "/", hosts=("evil.example",))[0] == 403)
for origin in ["http://evil.example", "null", "http://localhost:%d" % port, "https://" + host, "http://" + host + "/"]:
    check("Origin %s refused" % origin, ask("GET", "/api/state", headers=K + [("Origin", origin)])[0] == 403)
check("our own Origin accepted", ask("GET", "/api/state", headers=K + [("Origin", "http://" + host)])[0] == 200)
check("wake with the secret answers nothing", json.loads(ask("POST", "/api/wake", headers=[("X-Knet-Wake", "wake-me-please-0123456789")])[2]) == {})
check("wake without it", ask("POST", "/api/wake")[0] == 403 and ask("POST", "/api/wake", headers=[("X-Knet-Wake", "nope")])[0] == 403)
stale = fresh_code()
stale_at = time.time()

# Handler.
s, _, b = ask("POST", "/api/echo?a=1&b=%20", headers=K, body=json.dumps({"text": "x" * 60000}).encode())
j = json.loads(b)
check("large body and query", s == 200 and len(j["text"]) == 60000 and j["query"] == "a=1&b=%20" and j["method"] == "POST")
s, _, b = ask("GET", "/api/boom", headers=K)
check("a throwing handler is a 500 that names nothing", s == 500 and b"secret" not in b and b"error" in b)
s, _, b = ask("GET", "/api/empty", headers=K)
check("status without a body gets an error text", s == 404 and b"error" in b)
slow = threading.Thread(target=lambda: ask("GET", "/api/slow", headers=K))
slow.start()
time.sleep(0.2)
t = time.time()
check("a slow handler holds nobody up", ask("GET", "/api/state", headers=K)[0] == 200 and time.time() - t < 0.5)
slow.join()

# Bad requests.
for name, data, want in [
    ("long header line", req(headers=[("X-A", "a" * 5000)]), 431),
    ("long request line", req(path="/" + "a" * 5000), 431),
    ("head without end", b"GET / HTTP/1.1\r\nX: " + b"a" * 9000, 431),
    ("65 headers", req(headers=[("X-%d" % i, "1") for i in range(64)]), 431),
    ("body too large", b"POST /api/echo HTTP/1.1\r\nHost: %s\r\nContent-Length: 70000\r\n\r\n" % host.encode(), 413),
    ("huge length", b"GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: 99999999999999999999\r\n\r\n" % host.encode(), 400),
    ("negative length", b"GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: -1\r\n\r\n" % host.encode(), 400),
    ("two lengths", b"GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n" % host.encode(), 400),
    ("chunked", req(headers=[("Transfer-Encoding", "chunked")]), 400),
    ("bare newline", b"GET / HTTP/1.1\nHost: %s\r\n\r\n" % host.encode(), 400),
    ("folded header", b"GET / HTTP/1.1\r\nHost: %s\r\n more\r\n\r\n" % host.encode(), 400),
    ("space before colon", b"GET / HTTP/1.1\r\nHost : %s\r\n\r\n" % host.encode(), 400),
    ("zero byte", b"GET /\x00 HTTP/1.1\r\n\r\n", 400),
    ("not http", b"\x16\x03\x01\x02\x00garbage\r\n\r\n", 400),
    ("http/2", req(version="HTTP/2"), 400),
    ("absolute form", req(path="http://%s/" % host), 400),
]:
    got = raw(data)
    check(name, got.startswith(b"HTTP/1.1 %d " % want), repr(got[:20]))
check("62 headers, the key and the host are fine", ask("GET", "/api/state", headers=K + [("X-%d" % i, "1") for i in range(62)])[0] == 200)

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(req("GET", "/api/state", headers=K) + req("POST", "/api/echo", headers=K + [("Connection", "close")], body=b'{"text":"the second"}'))
got = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    got += b
s.close()
check("two requests in one packet, then close", got.count(b"HTTP/1.1 200") == 2 and b"browser.exe" in got and got.endswith(b'"text":"the second"}'))

t = time.time()
got = raw(req("GET", "/api/state", headers=K), chunk=1, gap=0.01)
check("one byte at a time", got.startswith(b"HTTP/1.1 200"), "%.1f s" % (time.time() - t))

results = {}


def dribble():
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    t = time.time()
    got = b""
    s.settimeout(0.7)
    for c in req("GET", "/api/state", headers=K):
        try:
            s.sendall(bytes([c]))
            got += s.recv(4096)
            break
        except socket.timeout:
            continue
        except OSError:
            break
    results["dribble"] = (got[:12], time.time() - t)


dripper = threading.Thread(target=dribble)
dripper.start()
dripper.join()
check("too slow a request ends at 10 seconds", results["dribble"][0] == b"HTTP/1.1 408" and 9 < results["dribble"][1] < 13, repr(results["dribble"]))

# The process seen from outside.
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wintypes.HANDLE


class PMC(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in
                ("peakws", "ws", "a", "b", "c", "d", "pagefile", "peakpagefile", "private")]


proc = k32.OpenProcess(0x1000 | 0x400, False, server.pid)


def vitals():
    m = PMC()
    m.cb = ctypes.sizeof(m)
    k32.K32GetProcessMemoryInfo(wintypes.HANDLE(proc), ctypes.byref(m), m.cb)
    h = wintypes.DWORD()
    k32.GetProcessHandleCount(wintypes.HANDLE(proc), ctypes.byref(h))
    t = [ctypes.c_ulonglong() for _ in range(4)]
    k32.GetProcessTimes(wintypes.HANDLE(proc), *[ctypes.byref(x) for x in t])
    return m.private, h.value, (t[2].value + t[3].value) / 1e7


# 200 connections that say nothing.
silent = []
for _ in range(200):
    c = socket.create_connection(("127.0.0.1", port), timeout=30)
    silent.append(c)
t = time.time()
s_status = ask("GET", "/api/state", headers=K)[0]
check("answers with 200 silent connections open", s_status == 200 and time.time() - t < 1.5, "%.3f s" % (time.time() - t))


def closed(c):
    c.setblocking(False)
    try:
        return c.recv(100) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


time.sleep(0.5)
early = sum(map(closed, silent))
check("only about 32 are kept", early >= 160, "%d of 200 closed at once" % early)
time.sleep(10.5)
late = sum(map(closed, silent))
check("all gone after the time limit", late == 200, "%d of 200" % late)
for c in silent:
    c.close()


def pull(conn, n, times=None):
    for _ in range(n):
        t0 = time.perf_counter()
        conn.request("GET", "/api/state", headers={"X-Knet-Key": key})
        r = conn.getresponse()
        body = r.read()
        if times is not None:
            times.append(time.perf_counter() - t0)
        assert r.status == 200 and len(body) > 9000


def keepalive():
    return http.client.HTTPConnection("127.0.0.1", port, timeout=10)


def processors():
    """(idle, all) time of the processors so far."""
    t = [ctypes.c_uint64() for _ in range(3)]
    ctypes.windll.kernel32.GetSystemTimes(*[ctypes.byref(x) for x in t])
    return t[0].value, t[1].value + t[2].value


# A bare socket: Python's http.client costs more than the answer does.
c = socket.create_connection(("127.0.0.1", port), timeout=10)
one = req("GET", "/api/state", headers=K)
times = []
idle0, all0 = processors()
for _ in range(1000):
    t0 = time.perf_counter()
    c.sendall(one)
    got = c.recv(65536)
    while b"\r\n\r\n" not in got:
        got += c.recv(65536)
    head, _, body = got.partition(b"\r\n\r\n")
    want = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
    while len(body) < want:
        body += c.recv(65536)
    times.append(time.perf_counter() - t0)
c.close()
times.sort()
idle1, all1 = processors()
busy = 1 - (idle1 - idle0) / max(1, all1 - all0)
most = 0.001 if busy < 0.6 else 0.005      # other tests may be running beside this one
check("a %d byte answer under %d ms" % (len(body), most * 1000), len(body) > 10000 and times[500] < most,
      "median %.0f us, 99th %.0f us, PC %.0f %% busy" % (times[500] * 1e6, times[990] * 1e6, busy * 100))

conns = [keepalive() for _ in range(4)]
for c in conns:
    pull(c, 250)
m0, h0, _ = vitals()
t = time.time()
ts = [threading.Thread(target=pull, args=(c, 5000)) for c in conns]
for x in ts:
    x.start()
for x in ts:
    x.join()
took = time.time() - t
m1, h1, _ = vitals()
check("20,000 requests, memory flat", m1 - m0 < 2000000, "%d -> %d bytes in %.1f s" % (m0, m1, took))
check("20,000 requests, handles flat", h1 - h0 <= 5, "%d -> %d" % (h0, h1))


def one_each(n):
    for _ in range(n):
        assert ask("GET", "/api/state", headers=K)[0] == 200


one_each(50)
time.sleep(0.5)
m0, h0, _ = vitals()
one_each(600)
time.sleep(0.5)
m1, h1, _ = vitals()
check("600 new connections, memory flat", m1 - m0 < 1500000, "%d -> %d" % (m0, m1))
check("600 new connections, handles flat", h1 - h0 <= 5, "%d -> %d" % (h0, h1))

idle = [keepalive() for _ in range(6)]
for c in idle:
    pull(c, 1)
time.sleep(1.5)
_, _, cpu0 = vitals()
time.sleep(5)
_, _, cpu1 = vitals()
check("quiet when idle with 6 connections", cpu1 - cpu0 < 0.1, "%.3f s of CPU in 5 s" % (cpu1 - cpu0))

time.sleep(max(0, 61 - (time.time() - stale_at)))
check("expired code refused", hello(stale)[0] == 403)

check("quit answers", ask("GET", "/api/quit", headers=K)[0] == 200)
try:
    out = server.communicate(timeout=5)[0]
except subprocess.TimeoutExpired:
    server.kill()
    out = "had to be killed"
check("http_stop ends http_run", server.returncode == 0 and "stopped" in out, out.strip())
print("FAILED: " + ", ".join(bad) if bad else "all passed")
if server.poll() is None:
    server.kill()
sys.exit(1 if bad else 0)
