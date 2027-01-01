# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The core against Debian's openvpn 2.6 server in the test machine.

python -P -E real.py ovpntest.exe [part of a test's name ...]"""
import base64, concurrent.futures, hashlib, json, os, random, socket, struct, sys, threading, time, traceback

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import certs, machine
from core import *

exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
only = sys.argv[2:]
AEAD = ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"]
CBC = ["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"]
ALL = "data-ciphers " + ":".join(AEAD + CBC)

# name: (tcp, the server's own lines, certificate)
servers = {
    "gcm": (False, "data-ciphers AES-256-GCM", "ec"),
    "gcm-tcp": (True, "data-ciphers AES-256-GCM", "ec"),
    "sha1": (False, ALL + "\nauth SHA1", "ec"),
    "sha256": (False, ALL + "\nauth SHA256", "ec"),
    "sha384": (True, ALL + "\nauth SHA384", "ec"),
    "sha512": (False, ALL + "\nauth SHA512", "ec"),
    "tls12": (False, ALL + "\ntls-version-max 1.2", "ec"),
    "rsa12": (True, ALL + "\ntls-version-max 1.2\nauth SHA1", "rsa"),
    "rsa13": (False, ALL + "\nauth SHA1", "rsa"),
    "ta0": (False, "tls-auth ta.key 0\nauth SHA1\n" + ALL, "ec"),
    "ta1": (True, "tls-auth ta.key 1\nauth SHA512\n" + ALL, "ec"),
    "ta": (False, "tls-auth ta.key\nauth SHA256\n" + ALL, "ec"),
    "crypt": (False, "tls-crypt tc.key\n" + ALL, "ec"),
    "crypt-tcp": (True, "tls-crypt tc.key\ntls-version-max 1.2\n" + ALL, "ec"),
    "crypt2": (False, "tls-crypt-v2 v2s.key force-cookie\n" + ALL, "ec"),
    "crypt2-tcp": (True, "tls-crypt-v2 v2s.key\n" + ALL, "ec"),
    "login": (False, "verify-client-cert none\nscript-security 3\nauth-user-pass-verify /root/t/check.sh via-env\nusername-as-common-name\n"
              "auth-gen-token 3600 120\nreneg-sec 20\n" + ALL, "ec"),
    "both": (True, "script-security 3\nauth-user-pass-verify /root/t/check.sh via-env\nauth SHA1\n" + ALL, "ec"),
    "reneg": (False, "reneg-sec 20\n" + ALL + "\nauth SHA1", "ec"),
    "reneg-tcp": (True, "reneg-sec 20\n" + ALL + "\nauth SHA256", "ec"),
    "quiet": (False, "reneg-sec 0\n" + ALL + "\nauth SHA1", "ec"),
    "quiet-tcp": (True, "reneg-sec 0\n" + ALL + "\nauth SHA1", "ec"),
    "lzo": (False, "comp-lzo no\nauth SHA1\n" + ALL, "ec"),
    "stub": (False, "compress stub\nauth SHA1\n" + ALL, "ec"),
    "stub2": (False, "compress stub-v2\npush \"compress stub-v2\"\nauth SHA1\n" + ALL, "ec"),
    "stub2-tcp": (True, "compress stub-v2\n" + ALL, "ec"),
    "again": (False, "explicit-exit-notify 1\n" + ALL, "ec"),
    "again-tcp": (True, ALL, "ec"),
    "gone": (False, "keepalive 1 4\n" + ALL, "ec"),
    "ping": (False, "keepalive 2 8\n" + ALL, "ec"),
    "self": (False, ALL, "self"),
    "small": (False, "tun-mtu 1280\npush \"tun-mtu 1280\"\nmssfix 0\n" + ALL, "ec"),
}
number = {n: i + 1 for i, n in enumerate(servers)}


def setup():
    """everything the servers need, and the keys the clients get"""
    made = {k: certs.Authority("knet test ca " + k, k) for k in ("ec", "rsa")}
    files = {"check.sh": "#!/bin/sh\n[ \"$username\" = anna ] && [ \"$password\" = 'pass word 1' ]\n"}
    client = {}
    for k, a in made.items():
        cert, key = a.leaf("server.knet.test", True, k)
        files["ca-" + k], files["cert-" + k], files["key-" + k] = a.pem, cert, key
        client[k] = (a.pem, *a.leaf("client one", False, k))
    client["old"] = (made["rsa"].pem, *made["rsa"].leaf_v1("client old"))
    cert, key = certs.alone("server.knet.test")
    files["ca-self"], files["cert-self"], files["key-self"] = made["ec"].pem, cert, key
    client["self"] = (cert, *client["ec"][1:])
    for n, (tcp, lines, kind) in servers.items():
        i = number[n]
        files[n + ".conf"] = f"""port {2000 + i}
proto {'tcp4-server' if tcp else 'udp4'}
dev tun{i}
topology subnet
server 10.90.{i}.0 255.255.255.0
server-ipv6 fd00:90:{i}::/64
ca ca-{kind}
cert cert-{kind}
key key-{kind}
dh none
duplicate-cn
verb 4
{'' if 'keepalive' in lines else 'keepalive 10 60'}
push "dhcp-option DNS 10.90.{i}.1"
push "dhcp-option DNS 9.9.9.9"
push "route 192.0.2.0 255.255.255.0"
{lines}
"""
    make = [["ta.key", ["--genkey", "secret"]], ["tc.key", ["--genkey", "secret"]], ["v2s.key", ["--genkey", "tls-crypt-v2-server"]],
            ["v2c.key", ["--tls-crypt-v2", "v2s.key", "--genkey", "tls-crypt-v2-client"]]]
    return {"files": files, "make": make, "servers": list(servers)}, client


class Guest:
    def __init__(self):
        self.plan, self.certs = setup()
        self.vm = machine.Machine([2000 + number[n] for n in servers if not servers[n][0]], [2000 + number[n] for n in servers if servers[n][0]])
        self.lock = threading.Lock()

    def ready(self):
        self.vm.wait(400)
        with open(os.path.join(here, "guest.py"), "rb") as f:
            code = base64.b64encode(f.read()).decode()
        self.p = self.vm.shell("python3 -u -c \"import base64;exec(base64.b64decode('%s'))\"" % code)
        self.p.stdin.write(json.dumps({"time": time.time(), **self.plan}).encode() + b"\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError(self.p.stderr.read().decode(errors="replace"))
        a = json.loads(line)
        if a["late"] or "error" in a["made"]:
            raise RuntimeError("%s\n%s" % (a["made"].get("error", ""), "\n".join(n + ":\n" + t for n, t in a["late"].items())))
        self.keys = a["made"]

    def ask(self, do, name=None, **more):
        with self.lock:
            self.p.stdin.write(json.dumps({"do": do, "name": name, **more}).encode() + b"\n")
            self.p.stdin.flush()
            return json.loads(self.p.stdout.readline())


def variants():
    """the test program with another IV_PROTO in it: a client that can do less.
    340: no peer id, no exporter, no exit notice inside the control channel; 342: with a peer id"""
    with open(exe, "rb") as f:
        d = f.read()
    assert d.count(b"IV_PROTO=478") == 1
    os.makedirs(os.path.join(here, "build"), exist_ok=True)
    for proto in ("340", "342"):
        with open(variant(proto), "wb") as f:
            f.write(d.replace(b"IV_PROTO=478", b"IV_PROTO=" + proto.encode()))


def variant(proto):
    return os.path.join(here, "build", "ovpntest-%s.exe" % proto)


def text(name, lines="", cert=None):
    tcp, own, kind = servers[name]
    ca, c, k = guest.certs[kind if cert == "none" else cert or kind]
    where = guest.vm.tcp if tcp else guest.vm.udp
    t = f"client\ndev tun\nproto {'tcp' if tcp else 'udp'}\nremote 127.0.0.1 {where[2000 + number[name]]}\nremote-cert-tls server\n{lines}\n<ca>\n{ca}</ca>\n"
    return t if cert == "none" else t + f"<cert>\n{c}</cert>\n<key>\n{k}</key>\n"


kept = []


class Client:
    def __init__(self, name, lines="", user="", word="", cert=None, proto=None, conf=None):
        self.name, self.n = name, number[name]
        self.c = Core(variant(proto) if proto else exe)
        made = self.c.conf(conf or text(name, lines, cert), user, word)
        if not made.startswith("ok"):
            self.c.close()
            raise RuntimeError("the file was refused: " + made)
        tcp = servers[name][0]
        self.l = Link(self.c, "127.0.0.1", (guest.vm.tcp if tcp else guest.vm.udp)[2000 + self.n], tcp)
        self.port = self.l.s.getsockname()[1]
        self.good = 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.drop()
        code = self.c.close()
        if code:
            raise RuntimeError("the test program ended with %s" % code)

    def up(self, limit=90):
        t = time.monotonic()
        self.l.start()
        if not self.l.up(limit):
            raise RuntimeError("not up after %.1f s: state %d, %s" % (time.monotonic() - t, self.c.status.state, self.c.status.says))
        s = self.c.status
        need(s.ip().startswith("10.90.%d." % self.n), "address " + s.ip())
        need(s.v6[:6] == socket.inet_pton(socket.AF_INET6, "fd00:90:%d::" % self.n)[:6] and any(s.v6[8:]), "IPv6 address")
        need([socket.inet_ntoa(d[12:]) for d in s.dns] == ["10.90.%d.1" % self.n, "9.9.9.9"], "name servers")
        return time.monotonic() - t

    def packet(self, data, six=False, dport=7000):
        s = self.c.status
        if six:
            return udp6(s.v6, socket.inet_pton(socket.AF_INET6, "fd00:90:%d::1" % self.n), 5000, dport, data)
        return udp4(s.ip(), "10.90.%d.1" % self.n, 5000, dport, data)

    def talk(self, sizes, six=False, window=8):
        """one packet of each size (all of it, with its head) goes there, is
        checked there, and comes back turned around: nothing lost, nothing changed"""
        head = 48 if six else 28
        waiting, todo, end = {}, list(sizes), time.monotonic() + 15
        while (todo or waiting) and time.monotonic() < end:
            while todo and len(waiting) < window:
                size = todo.pop()
                self.good += 1
                if size < head + 13:
                    data = b"x" * (size - head)
                    waiting[data] = data
                else:
                    body = os.urandom(size - head - 13)
                    data = b"E" + struct.pack(">I", self.good) + hashlib.sha256(body).digest()[:8] + body
                    waiting[data[1:5]] = body[::-1]
                p = self.packet(data, six)
                assert len(p) == size, (len(p), size)
                self.l.send(p)
            self.l.turn(0.2)
            for p in self.take(six):
                key = p[1:5] if p[:1] == b"e" else p
                want = waiting.pop(key, None)
                need(want is not None, "a packet nobody waited for")
                end = time.monotonic() + 15
                if p[:1] == b"e":
                    need(p[13:] == want and hashlib.sha256(want).digest()[:8] == p[5:13], "a packet came back changed")
        need(not waiting and not todo, "%d of %d packets did not come back" % (len(waiting) + len(todo), len(sizes)))

    def take(self, six=False):
        all_ = [(udp6_read if six else udp4_read)(p) for p in self.c.inner]
        self.c.inner.clear()
        # the machine also tells every client its own news (multicast)
        return [a[4] for a in all_ if a and a[2:4] == (7000, 5000) and a[4][:6] != b"settle"]

    def flow(self, seconds, gap):
        """packets all the time; gives how many went, how many came back, and the keys used"""
        waiting, keys, count, end = {}, [], 0, time.monotonic() + seconds
        most, slow = self.c.status.mtu, 0
        next_ = time.monotonic()
        while time.monotonic() < end or (waiting and time.monotonic() < end + 30):
            now_ = time.monotonic()
            # not more on the way than the machine's buffers hold
            if now_ >= next_ and now_ < end and len(waiting) < 40:
                next_ = max(next_ + gap, now_ - 0.2)
                count += 1
                body = os.urandom(random.randrange(0, most - 41))
                data = b"E" + struct.pack(">I", count) + hashlib.sha256(body).digest()[:8] + body
                waiting[data[1:5]] = (body[::-1], now_)
                self.l.send(self.packet(data))
            need(self.l.turn(max(0.0, min(0.05, next_ - time.monotonic()))), "the connection ended")
            for p in self.take():
                w = waiting.pop(p[1:5], None)
                need(w is not None and p[13:] == w[0], "a packet came back changed or twice")
                slow = max(slow, time.monotonic() - w[1])
            if not keys or keys[-1] != self.c.status.key:
                keys.append(self.c.status.key)
            need(self.c.status.state == 2, "state %d: %s" % (self.c.status.state, self.c.status.says))
        return count, len(waiting), keys, slow

    def drop(self):
        """away from this socket. A UDP port stays open until the end: for every
        packet that openvpn sends to a closed one it loses one of somebody else"""
        if self.l.tcp:
            self.l.s.close()
        else:
            kept.append(self.l.s)

    def bye(self):
        self.l.out(self.c.bye())
        self.drop()

    def settle(self):
        """until a word of ours has come back: what was sent before it is through as
        well. The machine is slow and stands still for seconds at times"""
        for i in range(40):
            word = b"settle%06d" % i
            self.l.send(self.packet(word))
            if self.l.until(lambda: any(p.endswith(word) for p in self.c.inner), 1.5):
                return
        raise AssertionError("nothing comes back")

    def leave(self):
        """the exit notice, seen in the server's log with this client's port: inside
        the control channel, or the old one between the data"""
        self.bye()
        need(guest.ask("until", self.name, words=[":%d Delayed exit in" % self.port, ":%d SIGUSR1[soft,remote-exit]" % self.port], limit=20),
             "the server did not see the leave")


def udp6(src, dst, sport, dport, data):
    u = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    c = checksum(src + dst + struct.pack(">II", len(u), 17) + u) or 65535
    return struct.pack(">IHBB", 6 << 28, len(u), 17, 64) + src + dst + u[:6] + struct.pack(">H", c) + u[8:]


def udp6_read(p):
    if len(p) < 48 or p[0] >> 4 != 6 or p[6] != 17:
        return None
    return p[8:24], p[24:40], *struct.unpack(">HH", p[40:44]), p[48:]


def need(ok, what):
    if not ok:
        raise AssertionError(what)


def some(mtu, n=120):
    """sizes to try: the ends, and some between"""
    return [28, 29, 40, 41, 42, mtu, mtu - 1, mtu - 2] + [random.randrange(41, mtu) for _ in range(n)]


# ---------------------------------------------------------------- the tests

tests = {}


def test(name):
    def put(f):
        tests[name] = f
        return f
    return put


def plain(server, lines="", words=(), all_sizes=False, **more):
    """up, data of many sizes over IPv4 and IPv6, a leave the server sees"""
    def run():
        with Client(server, lines, **more) as c:
            t = c.up()
            m = c.c.status.mtu
            c.talk(range(28, m + 1) if all_sizes else some(m))
            c.talk([48, 61, 62, m] + [random.randrange(61, m) for _ in range(30)], six=True)
            log = guest.ask("log", server)
            for w in words:
                need(w in log, "the server's log does not say: " + w)
            c.leave()
            return "up in %.1f s, %s, mtu %d, %d packets" % (t, CIPHERS[c.c.status.cipher], m, c.good)
    return run


TLS13, TLS12 = "Control Channel: TLSv1.3", "Control Channel: TLSv1.2"
tests["AES-256-GCM, TLS 1.3, udp, every size"] = plain("gcm", "cipher AES-256-GCM", [TLS13, "tls-ekm"], True)
tests["AES-256-GCM, TLS 1.3, tcp, every size"] = plain("gcm-tcp", "", [TLS13], True)
for i, c in enumerate(CBC):
    for d in ("sha1", "sha256", "sha384", "sha512"):
        tests["%s with %s" % (c, d.upper())] = plain(d, "data-ciphers %s\nauth %s" % (c, d.upper()))
    tests["%s, old derivation, P_DATA_V1" % c] = plain("sha1", "data-ciphers %s\nauth SHA1" % c, proto="340")
for c in AEAD:
    tests[c] = plain("sha256", "data-ciphers %s\nauth SHA256" % c)
    tests[c + ", old derivation, P_DATA_V2"] = plain("sha512", "data-ciphers %s\nauth SHA512" % c, proto="342")
    tests[c + ", old derivation, P_DATA_V1"] = plain("sha1", "data-ciphers %s\nauth SHA1" % c, proto="340")
tests["TLS 1.2, udp"] = plain("tls12", "", [TLS12])
tests["TLS 1.2, RSA, tcp, AES-128-CBC"] = plain("rsa12", "data-ciphers AES-128-CBC\nauth SHA1", [TLS12, "2048 bits RSA"])
tests["RSA, TLS 1.3, a version 1 client certificate"] = plain("rsa13", "data-ciphers AES-128-CBC\nauth SHA1", [TLS13], cert="old")
tests["TLS 1.2, a version 1 client certificate"] = plain("rsa12", "data-ciphers AES-128-CBC\nauth SHA1", [TLS12], cert="old")
tests["the server's certificate is the given CA"] = plain("self", "verify-x509-name server.knet.test name")
tests["comp-lzo no, CBC"] = plain("lzo", "comp-lzo no\ndata-ciphers AES-128-CBC\nauth SHA1")
tests["comp-lzo no, GCM"] = plain("lzo", "comp-lzo no")
tests["compress stub, CBC"] = plain("stub", "compress\ndata-ciphers AES-128-CBC\nauth SHA1")
tests["compress stub, GCM"] = plain("stub", "compress stub")
tests["compress stub-v2, CBC"] = plain("stub2", "compress stub-v2\ndata-ciphers AES-256-CBC\nauth SHA1")
tests["compress stub-v2, GCM, tcp"] = plain("stub2-tcp", "compress stub-v2")
tests["compression only pushed"] = plain("stub2", "")
tests["a server with a small MTU"] = plain("small", "tun-mtu 1280")


def wrapped(server, tag, key, extra="", **more):
    def run():
        return plain(server, extra + "\n<%s>\n%s</%s>" % (tag, guest.keys[key], tag), **more)()
    return run


tests["tls-auth, server 0, client 1"] = wrapped("ta0", "tls-auth", "ta.key", "key-direction 1\nauth SHA1")
tests["tls-auth, server 1, client 0, tcp"] = wrapped("ta1", "tls-auth", "ta.key", "key-direction 0\nauth SHA512\ndata-ciphers AES-256-CBC")
tests["tls-auth without a direction"] = wrapped("ta", "tls-auth", "ta.key", "auth SHA256")
tests["tls-crypt"] = wrapped("crypt", "tls-crypt", "tc.key")
tests["tls-crypt, TLS 1.2, tcp"] = wrapped("crypt-tcp", "tls-crypt", "tc.key", words=[TLS12])
tests["tls-crypt-v2 with a cookie"] = wrapped("crypt2", "tls-crypt-v2", "v2c.key")
tests["tls-crypt-v2, tcp"] = wrapped("crypt2-tcp", "tls-crypt-v2", "v2c.key")


@test("user and password, renewed with the server's token")
def _():
    with Client("login", "auth-user-pass", "anna", "pass word 1", cert="none") as c:
        c.up()
        count, lost, keys, slow = c.flow(47, 0.05)
        need(lost == 0, "%d of %d packets lost" % (lost, count))
        need(len(keys) >= 3, "keys %s" % keys)
        log = guest.ask("log", "login")
        need("Username/auth-token authentication succeeded for username 'anna'" in log, "the token was not used")
        c.bye()
        return "keys %s, %d packets, longest way %.0f ms" % (keys, count, slow * 1000)


@test("user and password in the file, with a certificate, tcp")
def _():
    t = text("both", "auth SHA1\ndata-ciphers AES-192-CBC") + "<auth-user-pass>\nanna\npass word 1\n</auth-user-pass>\n"
    with Client("both", conf=t) as c:
        c.up()
        c.talk(some(c.c.status.mtu))
        c.bye()


@test("a wrong password")
def _():
    for server, extra in (("login", {"cert": "none"}), ("both", {})):
        with Client(server, "auth-user-pass\nauth SHA1", "anna", "wrong", **extra) as c:
            t = time.monotonic()
            c.l.start()
            c.l.until(lambda: c.c.status.state == 4, 90)
            need(c.c.status.state == 4, "state %d" % c.c.status.state)
            says = c.c.status.says
            need("password" in says, says)
    return "%.1f s: %s" % (time.monotonic() - t, says)


def renewing(server, lines, seconds=65, least=4, gap=0.04):
    def run():
        with Client(server, lines) as c:
            c.up()
            count, lost, keys, slow = c.flow(seconds, gap)
            need(lost == 0, "%d of %d packets lost, keys %s" % (lost, count, keys))
            need(len(keys) >= least, "keys %s" % keys)
            c.bye()
            return "keys %s, %d packets, none lost, longest way %.0f ms" % (keys, count, slow * 1000)
    return run


tests["the server renews the keys every 20 s"] = renewing("reneg", "reneg-sec 0")
tests["the server renews the keys every 20 s, CBC"] = renewing("reneg", "reneg-sec 0\ndata-ciphers AES-128-CBC\nauth SHA1")
tests["the server renews the keys every 20 s, tcp"] = renewing("reneg-tcp", "reneg-sec 0\nauth SHA256")
tests["the client renews the keys every 20 s"] = renewing("quiet", "reneg-sec 20")
tests["the client renews the keys every 20 s, tcp, CBC"] = renewing("quiet-tcp", "reneg-sec 20\ndata-ciphers AES-256-CBC\nauth SHA1")
tests["both renew the keys every 20 s"] = renewing("reneg", "reneg-sec 20")


@test("pings keep an idle connection")
def _():
    with Client("ping") as c:
        c.up()
        t, sent, got = time.monotonic(), c.l.sent, c.l.got
        c.l.until(lambda: False, 21)
        need(c.c.status.state == 2, "state %d: %s" % (c.c.status.state, c.c.status.says))
        sent, got = c.l.sent - sent, c.l.got - got
        need(8 <= sent <= 13 and got >= 8, "%d sent, %d came" % (sent, got))
        need(ms() - c.c.status.heard < 8000, "last heard %d ms ago" % (ms() - c.c.status.heard))
        c.talk(some(c.c.status.mtu, 20))
        log = guest.ask("log", "ping")
        need("Inactivity timeout" not in log, "the server lost the client")
        c.bye()
        return "21 s idle: %d packets sent, %d came" % (sent, got)


@test("a server that says it starts again, udp")
def _():
    with Client("again") as c:
        c.up()
        c.talk(some(c.c.status.mtu, 20))
        t = time.monotonic()
        guest.ask("stop", "again")
        c.l.until(lambda: c.c.status.state == 1, 10)
        need(c.c.status.state == 1, "the restart was not noticed")
        noticed = time.monotonic() - t
        guest.ask("start", "again")
        need(c.l.up(90), "not up again: " + c.c.status.says)
        c.talk(some(c.c.status.mtu, 20))
        c.bye()
        return "noticed after %.1f s, up again after %.1f s" % (noticed, time.monotonic() - t)


@test("a server that dies without a word and comes back, udp")
def _():
    with Client("gone") as c:
        c.up()
        c.talk(some(c.c.status.mtu, 20))
        t = time.monotonic()
        guest.ask("stop", "gone", how="SIGKILL")
        guest.ask("start", "gone")
        c.l.until(lambda: c.c.status.state == 1, 15)
        need(c.c.status.state == 1, "the silence was not noticed")
        noticed = time.monotonic() - t
        need(c.l.up(90), "not up again: " + c.c.status.says)
        c.talk(some(c.c.status.mtu, 20))
        c.bye()
        return "noticed after %.1f s, up again after %.1f s" % (noticed, time.monotonic() - t)


@test("a server started again, tcp: a new connection and ovpn_start")
def _():
    with Client("again-tcp") as c:
        c.up()
        c.talk(some(c.c.status.mtu, 20))
        guest.ask("stop", "again-tcp")
        end = time.monotonic() + 10
        while c.l.turn() and time.monotonic() < end:
            pass
        guest.ask("start", "again-tcp")
        c.l.s.close()
        c.l.buf = b""
        c.l.connect()
        c.up()
        c.talk(some(c.c.status.mtu, 20))
        c.bye()


@test("the caller begins again on a new socket, udp")
def _():
    with Client("gcm") as c:
        c.up()
        for _ in range(3):
            c.talk(some(c.c.status.mtu, 10))
            c.drop()
            c.l.connect()
            c.up()
        c.bye()


def rough(server, lines, lose, seed, key=None):
    """control packets and data get lost, doubled and out of order"""
    def run():
        r = random.Random(seed)
        held = {True: [], False: []}

        def spoil(p, out):
            if not on:
                return [p]
            if r.random() < lose:
                return []
            give = [p, p] if r.random() < 0.2 else [p]
            if r.random() < 0.25:
                held[out].append(p)
                give = []
            elif held[out] and r.random() < 0.6:
                give.append(held[out].pop(r.randrange(len(held[out]))))
            return give

        extra = lines + ("\n<%s>\n%s</%s>" % (key[0], guest.keys[key[1]], key[0]) if key else "")
        with Client(server, extra) as c:
            on = True
            c.l.filter = spoil
            t = c.up(120)
            count = 0
            for _ in range(300):
                body = os.urandom(random.randrange(0, 1300))
                c.l.send(c.packet(b"E" + struct.pack(">I", count) + hashlib.sha256(body).digest()[:8] + body))
                count += 1
                c.l.turn(0.01)
            c.settle()
            back = [p[1:5] for p in c.take() if p[:1] == b"e" and hashlib.sha256(p[13:]).digest()[:8] == p[5:13]]
            need(len(back) == len(set(back)), "a packet came twice")
            need(len(back) > 60, "only %d of %d came back" % (len(back), count))
            on = False
            c.settle()
            c.take()
            c.talk(some(c.c.status.mtu, 20))
            c.bye()
            return "up in %.1f s, %d of %d came back" % (t, len(back), count)
    return run


for k in range(3):
    tests["a rough line, TLS 1.3 (%d)" % (k + 1)] = rough("gcm", "", 0.2, 100 + k)
    tests["a rough line, TLS 1.2 (%d)" % (k + 1)] = rough("tls12", "", 0.2, 200 + k)
tests["a rough line, tls-crypt"] = rough("crypt", "", 0.15, 300, ("tls-crypt", "tc.key"))
tests["a rough line, tls-crypt-v2"] = rough("crypt2", "", 0.15, 400, ("tls-crypt-v2", "v2c.key"))
tests["a rough line, tls-auth"] = rough("ta0", "key-direction 1\nauth SHA1\ndata-ciphers AES-128-CBC", 0.15, 500, ("tls-auth", "ta.key"))


@test("many packets from the server at once")
def _():
    with Client("gcm") as c:
        c.up()
        got = 0
        for size in (200, 1392):
            c.l.send(c.packet(b"B" + struct.pack(">HH", 1500, size)))
            seen = []
            end = time.monotonic() + 15
            while len(seen) < 1500 and time.monotonic() < end:
                c.l.turn(0.3)
                for p in c.take():
                    need(p[:1] == b"b" and hashlib.sha256(p[13:]).digest()[:8] == p[5:13], "a packet came changed")
                    seen.append(p[1:5])
            need(len(seen) == len(set(seen)), "a packet came twice")
            need(len(seen) > 1400, "%d of 1500 came" % len(seen))
            got += len(seen)
        c.bye()
        return "%d of 3000" % got


def refused(server, lines, words, cert=None, wrong_ca=False):
    """the client must not come up, and says why in plain words"""
    def run():
        t = text(server, lines, cert)
        if wrong_ca:
            t = t.replace(guest.certs["ec"][0], guest.certs["rsa"][0])
        with Client(server, conf=t) as c:
            c.l.start()
            c.l.until(lambda: c.c.status.state != 1, 60)
            need(c.c.status.state == 4, "state %d: %s" % (c.c.status.state, c.c.status.says))
            need(words in c.c.status.says, c.c.status.says)
            if words == "certificate" or words == "name":
                need(guest.ask("until", server, words=[":%d Received fatal SSL alert" % c.port], limit=10), "the server was not told")
            return c.c.status.says
    return run


tests["a server of another authority"] = refused("gcm", "", "certificate", wrong_ca=True)
tests["a server with another name"] = refused("gcm", "verify-x509-name other.knet.test name", "name")
tests["a server that wants another cipher"] = refused("gcm", "data-ciphers AES-128-CBC", "encryption")


@test("only TLS 1.3 allowed, the server has 1.2: no connection")
def _():
    # openvpn 2.6 keeps its TLS alert to itself, so there is only silence
    with Client("tls12", "tls-version-min 1.3") as c:
        c.l.start()
        c.l.until(lambda: c.c.status.state != 1, 20)
        need(c.c.status.state == 1, "state %d: %s" % (c.c.status.state, c.c.status.says))
        need("unsupported protocol" in guest.ask("log", "tls12"), "the server does not say why")


def one(name):
    t = time.monotonic()
    try:
        note, ok = tests[name]() or "", True
    except (AssertionError, RuntimeError, OSError) as e:
        note, ok = "%s: %s" % (type(e).__name__, e), False
    except Exception:
        note, ok = traceback.format_exc(), False
    return name, ok, note, time.monotonic() - t


def main():
    global guest
    t = time.monotonic()
    variants()
    machine.prepare()
    guest = Guest()
    bad = []
    try:
        guest.ready()
        print("     the machine and %d servers run after %.0f s" % (len(servers), time.monotonic() - t), flush=True)
        names = [n for n in tests if not only or any(o in n for o in only)]
        # the long ones first
        names.sort(key=lambda n: not ("renew" in n or "idle" in n or "every size" in n))
        with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("KNET_CLIENTS", "12"))) as ex:
            for f in concurrent.futures.as_completed([ex.submit(one, n) for n in names]):
                name, ok, note, took = f.result()
                print("%-4s %s%s [%.0f s]" % ("ok" if ok else "FAIL", name, " - " + note if note else "", took), flush=True)
                bad += [] if ok else [name]
        seen = guest.ask("seen")
        print("     the machine got %d whole packets and %d changed ones" % (seen["good"], seen["bad"]))
        if seen["bad"]:
            bad.append("changed packets")
        print(guest.ask("memory"))
        if bad and os.environ.get("KNET_LOGS"):
            for n in servers:
                with open(os.path.join(os.environ["KNET_LOGS"], n + ".log"), "w", encoding="utf-8") as f:
                    f.write(guest.ask("log", n))
    finally:
        guest.vm.off()
    if Core.finish():
        bad.append("end")
    print("%d tests, %d failed, %.0f s" % (len(names), len(bad), time.monotonic() - t))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
