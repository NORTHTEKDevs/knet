# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Changed and invented input for the core, behind a guard page: packets of real
sessions with the server of fake.py, what a server says inside TLS, and files.

python -P -E fuzz.py ovpntest.exe [millions of calls] [seed]"""
import concurrent.futures, os, random, struct, sys, time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import certs
from fake import *

exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
total = float(sys.argv[2]) * 1e6 if len(sys.argv) > 2 else 3e6
seed = int(sys.argv[3]) if len(sys.argv) > 3 else int.from_bytes(os.urandom(4), "big")
build = os.path.join(here, "build")
os.makedirs(build, exist_ok=True)
ca = certs.Authority("knet test ca")
mine = ca.leaf("client", False)
good = os.path.join(build, "fuzz-server.pem")
with open(good, "w") as f:
    f.write("".join(ca.leaf("server.knet.test", True)))
KEY = os.urandom(256)

TEXTS = [
    PUSH + ",peer-id 7,cipher AES-256-GCM", PUSH + ",dhcp-option DNS 10.8.0.1,dhcp-option DNS6 fd00::1,ifconfig-ipv6 fd00::2/64 fd00::1,cipher AES-128-GCM,peer-id 0,protocol-flags cc-exit tls-ekm",
    "PUSH_REPLY,redirect-gateway def1 ipv6,dhcp-option DNS 10.42.0.1,ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1,route-gateway 10.42.0.1,topology subnet,ping 10,ping-restart 30,ifconfig 10.42.0.46 255.255.248.0,peer-id 12,cipher AES-256-GCM",
    PUSH + ",auth-token SESS_ID_abcdefg,auth-token-user YmVybmQ=,tun-mtu 1400,link-mtu 1500,comp-lzo no,compress stub-v2,key-derivation tls-ekm",
    PUSH + ",push-continuation 2", "PUSH_REPLY,route 10.0.0.0 255.0.0.0,dns server 1 address 9.9.9.9 [fd00::9]:53,push-continuation 1", PUSH + ",fragment 1300", "PUSH_REPLY",
    "AUTH_FAILED", "AUTH_FAILED,TEMP[backoff 42,advance no]:later", "AUTH_FAILED,CRV1:R,E:id:dXNlcg==:Code", "AUTH_PENDING,timeout 60", "RESTART,[N]", "HALT", "EXIT", "INFO,x", "INFO_PRE,OPEN_URL:https://x",
    "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-server", "V4,cipher x,,,cipher AES-128-CBC,cipher ",
]
MORE = """key-direction 1
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
data-ciphers-fallback AES-128-CBC
verify-x509-name "O=knet test, CN=server.knet.test"
remote-cert-ku a0 88
pull-filter ignore "dhcp-option DNS6"
pull-filter accept route
dhcp-option DNS 1.1.1.1
dns server 1 address 9.9.9.9
ifconfig 10.1.1.1 255.255.255.0
keepalive 10 60
setenv opt block-outside-dns
mssfix 1300
compress stub-v2
remote-random
<connection>
remote b.example.net 443 tcp
</connection>
<auth-user-pass>
anna
geheim
</auth-user-pass>
"""


def count(c, cmd, seed, n, kind=0):
    """runs one of the fuzzers in the harness; its eight numbers"""
    c.call(cmd, struct.pack(">QIB", seed, n, kind))
    return struct.unpack("<8q", c.found)


def session(r):
    """a live state in one of many ways, at any moment of its life"""
    cipher = r.choice(CIPHERS[1:])
    wrap = r.choice([None, None, None, ("tls-auth", KEY, r.choice((0, 1, None))), ("tls-crypt", KEY), ("tls-crypt-v2", KEY, bytes(200) + b"\0\xca", r.random() < 0.5)])
    comp, line = r.choice([(None, "")] * 4 + [("lzo", "comp-lzo no"), ("stub", "compress"), ("stub-v2", "compress stub-v2")])
    s = Server(good, ca.pem, wrap=wrap, auth=r.choice(list(HASH)), cipher=cipher, comp=comp, peer=r.choice((None, 7)), tls12=r.random() < 0.4, piece=r.choice((1100, 1100, 300)))
    p = Pair(s, "data-ciphers %s\n%s\nauth-user-pass" % (cipher, line), "anna", "geheim", exe=exe)
    for t in TEXTS:
        p.c.call(b"P", t.encode())
    stop = r.randrange(1, 14) if r.random() < 0.3 else 10 ** 6  # in the middle of the start
    q, n = collections.deque(p.c.start()), 0
    while q and n < stop:
        for a in s.take(q.popleft()):
            q.extend(p.c.network(a))
            n += 1
    if p.st.state == 2:
        for i in range(6):
            p.c.network(s.seal(inner(r.choice((40, 100, 1300)), True)))
        p.c.network(s.seal(PING))
        if r.random() < 0.5:
            p.go(p.c.network(s.soft_reset()))
            p.c.network(s.seal(inner(200, True)))
    return p


def work(job):
    """one process: calls of all kinds until its share is done"""
    r, sums, t = random.Random("%d %d" % (seed, job)), {}, time.monotonic()
    share = total / JOBS
    while True:
        done = sum(v[0] for v in sums.values())
        if done >= share:
            return sums
        p = session(r)
        s = p.s
        up = p.st.state == 2

        def add(name, a):
            sums[name] = [x + y for x, y in zip(sums.get(name, [0] * 8), a)]

        add("packets of every kind", count(p.c, b"F", r.getrandbits(62), 12000, 1))
        if up:
            a = count(p.c, b"F", r.getrandbits(62), 12000, 0)
            add("data packets into a live session", a)
            # all of them were sent before or changed
            if a[1] and "GCM" in s.cipher and s.peer is not None:
                raise RuntimeError("%d wrong packets came through" % a[1])
            if p.st.state != 2 or a[2] or a[3]:
                raise RuntimeError("the session ended: " + p.st.says)
            add("what the server says inside TLS", count(p.c, b"M", r.getrandbits(62), 2000))
        if r.random() < 0.15:
            made = p.c.conf(s.file("auth-user-pass\n" + MORE, more="<cert>\n%s</cert>\n<key>\n%s</key>\n" % mine))
            if not made.startswith("ok"):
                raise RuntimeError(made)
            add("files", count(p.c, b"L", r.getrandbits(62), 1000))
        if p.c.close():
            raise RuntimeError("the test program ended")


JOBS = int(os.environ.get("KNET_JOBS", "4"))


def main():
    t = time.monotonic()
    sums, bad = {}, 0
    with concurrent.futures.ThreadPoolExecutor(JOBS) as ex:
        for f in concurrent.futures.as_completed([ex.submit(work, i) for i in range(JOBS)]):
            try:
                for name, v in f.result().items():
                    sums[name] = [x + y for x, y in zip(sums.get(name, [0] * 8), v)]
            except Exception as e:
                bad += 1
                print("FAIL seed %d: %s: %s" % (seed, type(e).__name__, e), flush=True)
    names = {"data packets into a live session": "%d calls, %d came through", "packets of every kind": "%d calls, %d came through, %d sessions broken, %d times failed for good",
             "what the server says inside TLS": "%d calls, %d times up, %d times failed for good, %d times again", "files": "%d calls, %d good ones"}
    for name, words in names.items():
        v = sums.get(name, [0] * 8)
        print("     %s: %s" % (name, words % tuple(v[:words.count("%d")])))
        # each of them has to reach the parts it is for
        if not bad and (v[0] == 0 or name != "data packets into a live session" and v[1] + v[2] == 0):
            bad += 1
            print("FAIL nothing reached " + name)
    bad += Core.finish()
    print("%-4s %.1f million calls, seed %d, %.0f s" % ("FAIL" if bad else "ok", sum(v[0] for v in sums.values()) / 1e6, seed, time.monotonic() - t))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
