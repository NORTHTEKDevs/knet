# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The core against the server of fake.py: every cipher and digest, replays,
forgeries, a server that breaks the rules, and all the times, on a clock that
goes as fast as the test likes.

python -P -E rules.py ovpntest.exe [part of a test's name ...]"""
import concurrent.futures, os, random, struct, sys, time, traceback

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import certs
from fake import *

exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
only = sys.argv[2:]
build = os.path.join(here, "build")
os.makedirs(build, exist_ok=True)
CBC, AEAD = CIPHERS[5:], CIPHERS[1:5]
tests = {}


def test(name):
    def put(f):
        tests[name] = f
        return f
    return put


def need(ok, what):
    if not ok:
        raise AssertionError(what)


def pem(name, pair):
    path = os.path.join(build, name + ".pem")
    with open(path, "w") as f:
        f.write(pair[0] + pair[1])
    return path


ca = certs.Authority("knet test ca")
other = certs.Authority("another ca")
good = pem("rules-server", ca.leaf("server.knet.test", True))
KEY = os.urandom(256)
LONG = PUSH.replace("ping-restart 60", "ping-restart 0")  # nobody minds the silence


def v2(size, cookie):
    return "tls-crypt-v2", KEY, os.urandom(size) + struct.pack(">H", size + 2), cookie


def server(**how):
    return Server(how.pop("pem", good), how.pop("authority", ca.pem), **how)


def pair(s=None, *a, **how):
    return Pair(s or server(), *a, exe=exe, **how)


# ------------------------------------------------------------ keys and data


@test("keys and packets as an independent program makes them")
def _():
    n = 0
    for cipher in AEAD + CBC:
        for auth in HASH if cipher in CBC else ["SHA1"]:
            for peer in (None, 0, 16777215):
                with pair(server(cipher=cipher, auth=auth, peer=peer, tls12=n % 2 == 1), "data-ciphers " + cipher).up() as p:
                    need(CIPHERS[p.st.cipher] == cipher, "cipher")
                    for size in [28, 29, 1400, p.st.mtu] + list(range(40, 58)):
                        need(p.both(size), "%s %s peer %s size %d" % (cipher, auth, peer, size))
                n += 1
    return "%d kinds" % n


@test("the framing of compression without compression")
def _():
    for comp, line, push in (("lzo", "comp-lzo no", ""), ("stub", "compress", ""), ("stub", "compress stub", ""), ("stub-v2", "compress stub-v2", ""),
                             ("lzo", "", ",comp-lzo no"), ("stub", "", ",compress stub"), ("stub-v2", "", ",compress stub-v2"), ("stub", "comp-lzo no", ",compress"),
                             (None, "comp-lzo no", ",compress migrate")):
        for cipher in ("AES-256-GCM", "AES-128-CBC"):
            with pair(server(cipher=cipher, comp=comp, pushes=[PUSH + ",cipher " + cipher + ",peer-id 7" + push]), "data-ciphers %s\n%s" % (cipher, line)).up() as p:
                need(all(p.both(s) for s in (28, 41, 300, p.st.mtu)), "%s %s" % (line, push))
                # an inner packet that starts like the frame head of stub-v2
                p.c.inner.clear()
                p.give(p.s.seal(b"\x50" + bytes(40)))
                need(not p.c.inner and p.st.state == 2, "that is no IP packet")
                # either head byte is good in both ways of one byte
                if comp in ("lzo", "stub"):
                    d = inner(100, True)
                    p.c.inner.clear()
                    p.give(p.s.seal(b"\xfa" + d, framed=True))
                    p.give(p.s.seal(b"\xfb" + d[1:] + d[:1], framed=True))
                    need(p.c.inner == [d, d], "the other head byte")


@test("really compressed packets end it with a sentence")
def _():
    for comp, line, d in (("lzo", "comp-lzo no", b"\x66" + bytes(50)), ("stub", "compress stub", b"\x69" + bytes(50)), ("stub-v2", "compress stub-v2", b"\x50\x01" + bytes(50))):
        with pair(server(comp=comp), line).up() as p:
            p.give(p.s.seal(d, framed=True))
            need(p.st.state == 4 and "compresses" in p.st.says, p.st.says)


@test("tls-auth and tls-crypt")
def _():
    for auth in HASH:
        for way in (0, 1, None):
            with pair(server(wrap=("tls-auth", KEY, way), auth=auth)).up() as p:
                need(p.both(), "%s %s" % (auth, way))
    with pair(server(wrap=("tls-crypt", KEY))).up() as p:
        need(p.both(), "tls-crypt")
    for size in (40, 300, 1022):
        for cookie in (False, True):
            with pair(server(wrap=v2(size, cookie))).up() as p:
                need(p.both() and max(len(q) for q in p.sent if q[0] >> 3 not in (DATA1, DATA2)) <= 1450, "tls-crypt-v2 with %d bytes, %s" % (size, cookie))
                p.give(p.s.soft_reset())
                need(p.st.key == 1 and p.both(), "its second key")
    # the wrong direction or key: the server's packets count for nothing
    s = server(wrap=("tls-auth", KEY, 0))
    with pair(s, conf=s.file().replace("key-direction 1", "key-direction 0")) as p:
        try:
            p.start()
            need(False, "the server took a wrong packet")
        except AssertionError as e:
            need(str(e) == "tls-auth", str(e))


def flips(p, times=1):
    """the packet with each byte changed in turn"""
    for i in range(len(p)):
        for _ in range(times):
            yield i, p[:i] + bytes([p[i] ^ random.randrange(1, 256)]) + p[i + 1:]


@test("no changed data packet gets through")
def _():
    count = 0
    for cipher in ("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC"):
        # with a digest the four bytes in front are not signed: that is how it is
        with pair(server(cipher=cipher, peer=None if "CBC" in cipher else 7), "data-ciphers " + cipher).up() as p:
            d = inner(60, True)
            g = p.s.seal(d)
            p.c.inner.clear()
            for i, q in flips(g, 3):
                p.give(q)
                need(not p.c.inner and p.st.state == 2, "byte %d of %s" % (i, cipher))
                count += 1
            for n in range(len(g)):
                p.give(g[:n])
                p.give(g + bytes(n + 1))
            need(not p.c.inner, "cut or longer")
            p.give(g)
            need(p.c.inner == [d], "the true one")
    return "%d forgeries" % count


@test("every packet number counts once, inside a window")
def _():
    for cipher, peer in (("AES-256-GCM", 7), ("AES-256-GCM", None), ("AES-128-CBC", None)):
        with pair(server(cipher=cipher, peer=peer), "data-ciphers " + cipher).up() as p:
            d = inner(40, True)

            def came(n):
                return p.back(d, number=n) == [d]

            need(not came(0), "number 0")
            need(came(1) and not came(1), "the same twice")
            need(came(3) and came(2) and not came(2) and not came(3), "out of order")
            need(came(10000) and not came(10000), "a jump")
            need(came(10000 - 8127) and not came(10000 - 8127), "the oldest in the window")
            need(not came(10000 - 8128) and not came(4), "too old")
            order = random.sample(range(2000, 10000), 300)
            need(all(came(n) for n in order), "in the window")
            need(not any(came(n) for n in order), "in the window again")
            need(came(10064) and came(10063) and came(10001) and not came(10064), "over the end of a word")
            for n in (18200, 18199, 26392, 26391, 26330):
                need(came(n) and not came(n), "number %d" % n)
            need(came(2 ** 31) and came(2 ** 31 - 8000) and not came(2 ** 31 - 9000) and came(2 ** 32 - 1), "large numbers")
            need(not came(2 ** 32 - 1) and not came(2 ** 31) and came(2 ** 32 - 2), "the end")


@test("an old control packet sent again counts for nothing")
def _():
    for wrap in (("tls-auth", KEY, 0), ("tls-crypt", KEY)):
        with pair(server(wrap=wrap)).up() as p:
            q = p.s.say("INFO,hello")
            need(len(q) == 1, "one packet")
            need(len(p.c.network(q[0])) == 1, "it is acknowledged")
            need(not p.c.network(q[0]), "and once only")
            for i, r in flips(q[0]):
                need(not p.c.network(r), "changed at %d" % i)
            # the clock of the stamps does not go back
            head, rest = p.s.pack(CONTROL, 0, b"", number=0)[:9], b"\0" + struct.pack(">I", 1)
            need(not p.c.network(p.s.cover(head, rest, 50, p.s.time - 1)), "an older time")
            need(not p.c.network(p.s.cover(head, rest, 0, p.s.time + 1)), "number 0")
            need(p.c.network(p.s.cover(head, rest, 1, p.s.time + 1)), "a newer time")
            need(p.both(), "it goes on")


# ------------------------------------------------------------ control packets


@test("a rough line")
def _():
    slow = 0
    for seed in range(60):
        wrap = [None, ("tls-auth", KEY, 1), ("tls-crypt", KEY), v2(300, False), v2(300, True)][seed % 5]
        with pair(server(wrap=wrap, tls12=seed % 2 == 0, piece=[1100, 400, 250][seed % 7 % 3])) as p:
            need(p.rough(seed) == 2, "seed %d: state %d after %d ms: %s" % (seed, p.st.state, p.c.now, p.st.says))
            slow = max(slow, p.c.now)
            need(p.both(), "seed %d: data" % seed)
    return "60 starts, the slowest took %.1f s of its clock" % (slow / 1000)


@test("everything three times")
def _():
    with pair() as p:
        take = p.s.take
        p.s.take = lambda q: [r for r in take(q) for _ in range(3)]
        p.start()
        need(p.st.state == 2 and p.s.heard.count("PUSH_REQUEST") == 1, "state %d" % p.st.state)


@test("wrong control packets are passed over")
def _():
    for wrap in (None, ("tls-crypt", KEY)):
        with pair(server(wrap=wrap)) as p:
            s = p.s
            first = p.c.start()[0]
            s.take(first)
            k = s.keys[0]
            own = first[1:9]
            bad = [
                s.pack(RESET_S, 0, acks=[], number=0),  # answers nothing
                s.pack(RESET_S, 0, acks=[0], peer=os.urandom(8), number=0),  # somebody else's
                s.pack(CONTROL, 0, b"x", acks=[0], number=0),
                s.pack(RESET_S, 1, acks=[0], number=0), s.pack(RESET_S, 0, acks=[0], number=1),
                s.pack(SOFT, 1, acks=[0], number=0),
                s.cover(bytes([RESET_S << 3]) + s.sid, b"\xff" + bytes(300)), s.cover(bytes([RESET_S << 3]) + s.sid, b"\x09" + bytes(36) + own + bytes(4)),
                s.cover(bytes([RESET_S << 3]) + s.sid, b""), s.cover(bytes([RESET_S << 3]) + s.sid, b"\x01" + bytes(4) + own),
            ]
            for i, q in enumerate(bad):
                need(not p.c.network(q) and p.st.heard == 0, "packet %d" % i)
            whole = s.pack(RESET_S, 0, acks=[0], number=0)
            for n in range(len(whole)):
                need(not p.c.network(whole[:n]) and p.st.heard == 0, "cut to %d" % n)
            p.give(whole)
            need(p.st.state == 2, "it goes on: " + p.st.says)
            before = p.c.now
            p.c.now += 500
            for q in (s.pack(RESET_S, 0, acks=[0], sid=os.urandom(8), number=0), s.pack(CONTROL, 0, b"x", sid=os.urandom(8), number=k.next_out),
                      s.pack(CONTROL, 0, b"x", acks=[1], peer=os.urandom(8), number=k.next_out), s.pack(SOFT, 2, acks=[], number=0), s.pack(SOFT, 1, acks=[], number=1),
                      s.pack(CONTROL, 1, b"x", acks=[], number=0), s.pack(CONTROL, 0, b"x" * 2500, acks=[], number=k.next_out)):
                p.c.network(q)
                need(p.st.heard == before or q[0] >> 3 == CONTROL, "heard")
                need(p.st.state == 2, "state")
            # numbers far ahead and long past, acknowledgements for nothing
            for n in (k.next_out + 12, k.next_out + 4000000, 2 ** 32 - 1):
                p.give(s.pack(CONTROL, 0, b"zz", acks=[], number=n))
            p.give(s.pack(ACK, 0, acks=[5, 99, 2 ** 32 - 1, 0]))
            need(p.both() and p.st.state == 2, "it goes on")


@test("damaged TLS starts anew")
def _():
    for tcp in (False, True):
        with pair(tcp=tcp).up() as p:
            p.go(p.c.network(p.s.pack(CONTROL, 0, os.urandom(300))))
            need(p.st.state == 1 and "damaged" in p.st.says, "state %d: %s" % (p.st.state, p.st.says))
            sid = p.s.peer_sid
            p.wait(900)
            need(p.s.peer_sid == sid, "too soon")
            p.wait(300)
            if tcp:
                need(p.s.peer_sid == sid and p.st.state == 1, "over TCP the caller begins")
                p.start()
            need(p.st.state == 2 and p.s.peer_sid != sid and p.both(), "up again")


# ------------------------------------------------------------ who the server is


@test("a certificate that is not right")
def _():
    selfs = certs.alone("server.knet.test")
    for name, how, line, words in (
            ("another authority", {"authority": other.pem}, "", "somebody else"),
            ("past", {"pem": pem("past", ca.leaf("server.knet.test", True, start=-9, days=-2))}, "", "past its date"),
            ("future", {"pem": pem("future", ca.leaf("server.knet.test", True, start=3))}, "", "later date"),
            ("a client's", {"pem": pem("client", ca.leaf("server.knet.test", False))}, "", "not one for servers"),
            ("another name", {}, "verify-x509-name server2.knet.test name", "another name"),
            ("the wrong beginning", {}, "verify-x509-name xserver name-prefix", "another name"),
            ("the wrong subject", {}, 'verify-x509-name "O=knet, CN=server.knet.test"', "another name"),
            ("itself, unknown", {"pem": pem("self", selfs)}, "", "somebody else")):
        for tls12 in (False, True):
            with pair(server(tls12=tls12, **how), line) as p:
                try:
                    p.start()
                    told = False
                except ssl.SSLError as e:
                    told = "alert" in str(e).lower()
                need(p.st.state == 4 and words in p.st.says, "%s: state %d, %s" % (name, p.st.state, p.st.says))
                need(told, name + ": the server was not told")
                p.c.now += 100000
                need(not p.c.tick() and p.st.state == 4, name + ": it goes on")
    for line in ("verify-x509-name server.knet.test name", "verify-x509-name server.knet name-prefix", 'verify-x509-name "O=knet test, CN=server.knet.test"'):
        with pair(None, line).up():
            pass
    with pair(server(pem=pem("self", selfs), authority=selfs[0])).up() as p:
        need(p.both(), "its own authority")


@test("a server that wants our certificate")
def _():
    s = server()
    s.context.verify_mode = ssl.CERT_REQUIRED
    s.context.load_verify_locations(cadata=ca.pem)
    mine = ca.leaf("client", False)
    with pair(s, conf=s.file(more="<cert>\n%s</cert>\n<key>\n%s</key>\n" % mine)).up() as p:
        need(p.both(), "data")
    old = ca.leaf_v1("client")
    with pair(s, conf=s.file(more="<cert>\n%s</cert>\n<key>\n%s</key>\n" % old)).up() as p:
        need(p.s.keys[0].tls.getpeercert(True) == ssl.PEM_cert_to_DER_cert(old[0]), "the version 1 certificate")


# ------------------------------------------------------------ the key message


@test("the server's key message, whole, in pieces and wrong")
def _():
    long = "V4," + "x" * 1900
    with pair(server(options=long)).up():
        pass
    s = server(keep_quiet=["key"])
    with pair(s) as p:
        p.start()
        need(p.st.state == 1, "without the message")
        whole = b"\0\0\0\0\2" + s.keys[0].r + struct.pack(">H", 5) + b"V4,x\0" + b"\0\0\0\0"
        for i in range(0, 76, 7):
            p.give(s.say(whole[i:min(i + 7, 76)]))
        need(p.st.state == 2 and p.both(), "in pieces")
    for name, m in (("first bytes", b"\1\0\0\0\2" + bytes(64) + b"\0\1\0"), ("another method", b"\0\0\0\0\3" + bytes(64) + b"\0\1\0"),
                    ("too long", b"\0\0\0\0\2" + bytes(64) + b"\xff\xff" + bytes(3000)), ("text", b"HTTP/1.1 400 Bad Request\r\n\r\n" + b" " * 80)):
        s = server(keep_quiet=["key"])
        with pair(s) as p:
            p.start()
            p.give(s.say(m))
            need(p.st.state == 1 and "damaged" in p.st.says, "%s: %d %s" % (name, p.st.state, p.st.says))


# ------------------------------------------------------------ PUSH_REPLY


def pushed(*pushes, lines="", state=2, says="", **how):
    with pair(server(pushes=list(pushes), **how), lines) as p:
        p.start()
        need(p.st.state == state and says in p.st.says, "%s: state %d, %s" % (str(pushes)[:90], p.st.state, p.st.says))
        need(state != 2 or p.both(), "%s: data" % str(pushes)[:90])
        return p.st


@test("settings from the server")
def _():
    s = pushed(PUSH + ",peer-id 7,cipher AES-256-GCM,dhcp-option DNS 10.8.0.1,dhcp-option DNS6 fd00::1,dhcp-option DOMAIN x.y,dns server 1 address 9.9.9.9 [fd00::9]:53")
    need([d.hex()[-8:] for d in s.dns] == ["0a080001", "00000001", "09090909", "00000009"], [d.hex() for d in s.dns])
    # what OpenVPN calls a long list comes in several messages
    s = pushed("PUSH_REPLY,route 1.2.3.0 255.255.255.0,ifconfig 10.8.0.2 10.8.0.1,push-continuation 2", "PUSH_REPLY,peer-id 7,cipher AES-256-GCM,dhcp-option DNS 1.1.1.1,push-continuation 1")
    need(s.ip() == IP and len(s.dns) == 1, "both parts")
    pushed("PUSH_REPLY,ifconfig 10.8.0.2 10.8.0.1,push-continuation 2", state=1)
    s = pushed("PUSH_REPLY,ifconfig-ipv6 fd00:1::2/64 fd00:1::1,peer-id 7,cipher AES-256-GCM")
    need(s.v6.hex() == "fd000001000000000000000000000002" and s.ip() == "", s.v6.hex())
    pushed("PUSH_REPLY,ping 10,peer-id 7,cipher AES-256-GCM", state=4, says="no address")
    pushed("PUSH_REPLY", state=4)
    pushed("PUSH_REPLY,ifconfig 300.1.1.1 1.1.1.1,cipher AES-256-GCM,peer-id 7", state=4, says="no address")
    # the cipher: pushed, from the server's options, from the file
    pushed(PUSH + ",peer-id 7", options="V4,dev-type tun,cipher AES-256-GCM,auth x")
    pushed(PUSH + ",peer-id 7", options="", cipher="AES-128-CBC", lines="cipher AES-128-CBC")
    pushed(PUSH + ",peer-id 7", options="V4,cipher AES-192-CBC", cipher="AES-192-CBC", lines="data-ciphers AES-256-GCM:AES-192-CBC")
    pushed(PUSH + ",peer-id 7", options="V4,cipher BF-CBC", state=4, says="encryption")
    for c in ("BF-CBC", "AES-256-CBC", "none", "", "x" * 60):
        pushed(PUSH + ",peer-id 7,cipher " + c, state=4, says="encryption")
    pushed(PUSH + ",cipher aes-256-gcm,peer-id 7")
    for c in ("comp-lzo yes", "comp-lzo adaptive", "comp-lzo", "compress lzo", "compress lz4", "compress lz4-v2"):
        pushed(PUSH + ",cipher AES-256-GCM,peer-id 7," + c, state=4, says="compresses")
    pushed(PUSH + ",cipher AES-256-GCM,peer-id 7,fragment 1300", state=4)
    pushed(PUSH + ",cipher AES-256-GCM,peer-id 7,protocol-flags cc-exit dyn-tls-crypt", state=4)
    # what the file does not want
    s = pushed(PUSH + ",cipher AES-256-GCM,peer-id 7,dhcp-option DNS 1.1.1.1,comp-lzo yes", lines='pull-filter accept "dhcp-option DNS"\npull-filter ignore dhcp-option\npull-filter ignore "comp-lzo "')
    need(len(s.dns) == 1, "accept before ignore")
    pushed(PUSH + ",cipher AES-256-GCM,peer-id 7", lines='pull-filter reject "route-gateway"', state=4, says="pull-filter")
    # a second PUSH_REPLY changes nothing
    with pair().up() as p:
        p.give(p.s.say("PUSH_REPLY,ifconfig 10.9.9.9 255.255.255.0,cipher AES-128-GCM"))
        need(p.st.ip() == IP and p.both(), "a second one")


@test("absurd settings")
def _():
    rest = ",peer-id 7,cipher AES-256-GCM"
    many = [",".join(["x"] * 7000), "," * 16000, "a" * 16000, "ifconfig " * 1500, ",".join(["dhcp-option DNS 1.1.1.%d" % (i % 255) for i in range(600)]),
            ",".join("route 10.%d.0.0 255.255.0.0" % (i % 255) for i in range(500)), '"unclosed', "'unclosed", "\\", "ping \\q", '"a" "b" "c"', "a b c d e f g h i j k l m n o p q r s t",
            "x" * 254, "x" * 255, "x" * 256, "route " + "y" * 300, "dns server 1 address " + " ".join(["1.1.1.1"] * 30), "dns server 99999999999999999999 address", "dns", "dhcp-option",
            "dhcp-option DNS", "dhcp-option DNS 1.2.3", "dhcp-option DNS ::ffff:1.2.3.4:53", "dhcp-option DNS [", "dhcp-option DNS :53", "auth-token", "auth-token " + "t" * 240, "auth-token-user ####", "auth-token-user " + "QUJD" * 60,
            "auth-token-user", "setenv-safe a b", "echo hello", "\t\t\t", "   ", "key-derivation", "key-derivation x", "protocol-flags", "protocol-flags x y z", "push-continuation 3", "push-continuation -1",
            "ifconfig-ipv6 ::/0 ::", "ifconfig-ipv6 zz", "topology", "tun-mtu", "mssfix 1", "inactive 1", "ping-exit 60"]
    n = 0
    for m in many:
        s = pushed(PUSH + "," + m + rest)
        need(576 <= s.mtu <= 1600 and len(s.dns) <= 8, "%s: mtu %d, %d dns" % (m[:40], s.mtu, len(s.dns)))
        n += 1
    big = ["0", "1", "-1", "4294967296", "999999999999999", "9999999999999999", "99999999999999999999999999", "0x10", "1e9", "", " "]
    for name in ("ping", "ping-restart", "ping-exit", "tun-mtu", "link-mtu", "sndbuf"):
        for v in big:
            with pair(server(pushes=[PUSH + ",%s %s" % (name, v) + rest])) as p:
                p.start()
                need(p.st.state == 2 and 576 <= p.st.mtu <= 1600, "%s %s: state %d mtu %d" % (name, v, p.st.state, p.st.mtu))
                p.wait(3000, 500)
                n += 1
    for v in big + ["16777216", "-7", "7 7"]:
        with pair(server(pushes=[PUSH + ",cipher AES-256-GCM,peer-id " + v])) as p:
            p.start()
            need(p.st.state == 2, "peer-id " + v)
            q = p.c.send(inner(40))[0]
            want = DATA2 if v in ("0", "1", "7 7") else DATA1
            need(q[0] >> 3 == want, "peer-id %s: kind %d" % (v, q[0] >> 3))
            n += 1
    # bytes that are no text
    for m in (b"PUSH_REPLY,\xff\xfe\x80,ping \xc3\x28," + bytes(range(1, 44)) + b",", b"PUSH_REPLY,ifconfig \xff.1.1.1 1.1.1.1,"):
        pushed(m + PUSH[11:].encode() + rest.encode() + b"\0")
        n += 1
    pushed(b"PUSH_REPLY" + b"\xff" * 5000 + b"\0", state=1)
    # no comma after the word, no end, an end in the middle
    pushed("PUSH_REPLYx" + PUSH[10:] + rest, state=1)
    pushed((PUSH + rest).encode(), state=1)
    pushed(b"\0\0\0" + (PUSH + rest).encode() + b"\0\0\0PUSH_REPLY\0")
    return "%d kinds" % n


# ------------------------------------------------------------ what else it says


@test("a login that is refused")
def _():
    s = server(pushes=["AUTH_FAILED"])
    with pair(s, "auth-user-pass", "anna", "geheim") as p:
        p.start()
        need(s.client["user"] == b"anna" and s.client["word"] == b"geheim", "login")
        need(p.st.state == 4 and "password" in p.st.says, p.st.says)
    # the login is right, something else is wrong
    with pair(server(pushes=["AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)"]), "auth-user-pass", "anna", "geheim") as p:
        p.start()
        need(p.st.state == 4 and "encryption" in p.st.says, p.st.says)
    for m, words in (("AUTH_FAILED", "does not let"), ("AUTH_FAILED,Zertifikat ung\u00fcltig", "does not let"), ("AUTH_FAILED,CRV1:R,E:abc:dXNlcg==:Code?", "one-time code"), ("HALT,x", "told knet to stop")):
        pushed(m, state=4, says=words)
    with pair(server(pushes=["AUTH_FAILED,TEMP[backoff 7,advance no]:come back"])) as p:
        p.start()
        sid = p.s.peer_sid
        need(p.st.state == 1 and "busy" in p.st.says, p.st.says)
        p.s.pushes = [PUSH + ",peer-id 7,cipher AES-256-GCM"]
        p.wait(6800)
        need(p.s.peer_sid == sid, "it did not wait")
        p.wait(400)
        need(p.st.state == 2 and p.both(), "after the wait")


@test("the server ends a session")
def _():
    for m, words in (("RESTART", "starting again"), ("RESTART,[N]", "starting again"), ("EXIT", "ended the connection"), (None, "ended the connection")):
        with pair().up() as p:
            sid = p.s.peer_sid
            p.give(p.s.say(m) if m else p.s.seal(OCC + b"\x06"))
            need(p.st.state == 1 and words in p.st.says, "%s: %d %s" % (m, p.st.state, p.st.says))
            p.wait(1100)
            need(p.st.state == 2 and p.s.peer_sid != sid and p.both(), "%s: not up again" % m)
    with pair().up() as p:
        for m in ("INFO,hello", "INFO_PRE,x", "CR_RESPONSE,x", "", "x" * 3000, b"\0" * 5000, b"\xff" * 5000 + b"\0", "PUSH_REQUEST", "auth_failed", "EXI"):
            p.give(p.s.say(m))
        p.give(p.s.seal(PING))
        p.give(p.s.seal(OCC + b"\x00"))
        for d in (b"\x45", b"\x45" + bytes(30), b"\x46" + bytes(19), bytes(1), b"\x60" + bytes(60), b"\x60" + bytes(3) + b"\xff\xff" + bytes(60), b"\x4f\0\0\x14" + bytes(16), PING[:15], OCC):
            need(p.back(d) in ([], [d], [d[:40]]) and p.st.state == 2, d.hex())
        need(p.both(), "it goes on")


@test("a token stands for the password")
def _():
    token, word = (b"bernd", b"SESS_ID_abc"), (b"anna", b"geheim")
    fine = [LONG + ",peer-id 7,cipher AES-256-GCM,auth-token SESS_ID_abc,auth-token-user YmVybmQ="]
    s = server(pushes=fine)
    with pair(s, "auth-user-pass\nreneg-sec 100", "anna", "geheim").up() as p:
        p.wait(101000, 1000)
        need(p.st.key == 1 and s.logins == [word, token], "for the next key: %s" % s.logins)
        p.give(s.say("RESTART"))
        p.wait(1100)
        need(p.st.state == 2 and s.logins[2:] == [token], "for the next session: %s" % s.logins)
        # it is too old: the password at once, without a new question to anybody
        s.pushes = lambda c: ["AUTH_FAILED,SESSION:Token expired"] if c["word"] == token[1] else fine
        p.give(s.say("RESTART"))
        p.wait(1100)
        need(p.st.state == 2 and p.both() and s.logins[3:] == [token, word], "after an old token: %s" % s.logins)
        s.pushes = ["AUTH_FAILED"]
        p.give(s.say("RESTART"))
        p.wait(1200)
        need(p.st.state == 4 and "password" in p.st.says and s.logins[5:] == [token, word], "%s %s" % (p.st.says, s.logins))


# ------------------------------------------------------------ new keys


@test("new keys from the server, seven and more")
def _():
    with pair().up() as p:
        ids = []
        for turn in range(10):
            old = p.s.newest()
            p.give(p.s.soft_reset())
            new = p.s.newest()
            ids.append(p.st.key)
            need(p.st.key == new and p.st.state == 2, "key %d" % p.st.key)
            # until the server uses the new key, the old one goes out; both come in
            q = p.c.send(inner(50))[0]
            need(q[0] & 7 == old, "the server may not be ready yet")
            p.s.take(q)
            d = inner(60, True)
            need(p.back(d, key=old) == [d] and p.back(d, key=new) == [d], "both keys come in")
            q = p.c.send(inner(50))[0]
            need(q[0] & 7 == new, "now the new one")
            p.s.take(q)
            need(p.back(d, key=old) == [d], "the old one still comes in")
            p.wait(5000)
        need(ids == [1, 2, 3, 4, 5, 6, 7, 1, 2, 3], ids)


@test("the new key when it is half a minute old, also when the server is silent")
def _():
    for options in ("hand-window 40\nreneg-sec 1000", "hand-window 10\nreneg-sec 50", ""):
        with pair(None, options).up() as p:
            p.give(p.s.soft_reset())
            p.wait(29000)
            need(p.c.send(inner())[0][0] & 7 == 0, "too early")
            p.wait(1100)
            need(p.c.send(inner())[0][0] & 7 == 1, "too late")


@test("new keys from us, and the end of the old one")
def _():
    with pair(server(pushes=[LONG + ",peer-id 7,cipher AES-256-GCM"]), "reneg-sec 100\ntran-window 50").up() as p:
        p.wait(99500)
        need(p.st.key == 0, "too early")
        p.wait(1000)
        need(p.st.key == 1 and p.both(), "key %d" % p.st.key)
        d = inner(60, True)
        need(p.back(d, key=0) == [d], "the old one lives")
        p.wait(50000)
        need(p.back(d, key=0) == [], "the old one is gone")
        need(p.both(), "the new one works")
        p.wait(100000)
        need(p.st.key == 2 and p.both(), "the next")
        # a server that does not take part: the session begins again
        s = p.s
        s.quiet.add("tls")
        sid = s.peer_sid
        p.wait(50000)
        need(p.st.key == 3 and p.st.state == 2 and p.back(d, key=2) == [d], "in the meantime")
        s.quiet.clear()
        p.wait(62000)
        need(s.peer_sid != sid and p.st.state == 2 and p.both(), "a new session")


@test("both begin the new key at once")
def _():
    with pair(server(pushes=[LONG + ",peer-id 7,cipher AES-256-GCM"]), "reneg-sec 100").up() as p:
        p.wait(99900)
        ours = []
        while not ours:
            p.c.now += 20
            ours = [q for q in p.c.tick() if q[0] >> 3 == SOFT]
        theirs = p.s.soft_reset()
        p.give(theirs)
        # ours arrives as a packet of the key the server has just begun
        k = p.s.keys[1]
        k.acks.append(0)
        k.next_in = max(k.next_in, 1)
        p.give(p.s.more(k))
        p.go([])
        p.wait(3000)
        need(p.st.key == 1 and p.st.state == 2 and p.both(), "state %d key %d" % (p.st.state, p.st.key))


# ------------------------------------------------------------ time


@test("a server that never answers")
def _():
    with pair(server(keep_quiet=["reset"])) as p:
        t0, at, sids = p.c.now, [], set()
        for q in p.c.start():
            at.append(0)
            sids.add(q[1:9])
        while p.c.now < t0 + 59900:
            p.c.now += 100
            for q in p.c.tick():
                at.append(p.c.now - t0)
                sids.add(q[1:9])
        need(at == [0, 1000, 3000, 7000, 15000, 23000, 31000, 39000, 47000, 55000] and len(sids) == 1, at)
        need(p.st.state == 1 and "not answered" in p.st.says and p.st.heard == 0, p.st.says)
        for _ in range(20):
            p.c.now += 100
            for q in p.c.tick():
                sids.add(q[1:9])
        need(len(sids) == 2, "a new session")
        p.s.quiet.clear()
        p.wait(4000)
        need(p.st.state == 2 and p.both(), "then it answers")


@test("a server that stops in the middle of the start")
def _():
    for what, words in (("tls", "too slowly"), ("key", "too slowly"), ("push", "which address")):
        with pair(server(keep_quiet=[what])) as p:
            p.start()
            p.wait(59000)
            need(p.st.state == 1, "%s: state %d" % (what, p.st.state))
            asked = p.s.heard.count("PUSH_REQUEST")
            need(asked == (12 if what == "push" else 0), "%s: asked %d times" % (what, asked))
            p.wait(1000)
            need(p.st.state == 1 and words in p.st.says, "%s: %s" % (what, p.st.says))
            p.s.quiet.clear()
            p.wait(1200)
            need(p.st.state == 2 and p.both(), what + ": up in the end")
    # it asks somebody else first
    with pair(server(pushes=["AUTH_PENDING,timeout 90", "INFO_PRE,x"])) as p:
        p.start()
        p.wait(80000)
        need(p.st.state == 1 and p.st.says == "", "it waits: " + p.st.says)
        p.s.pushes = [PUSH + ",peer-id 7,cipher AES-256-GCM"]
        p.wait(6000)
        need(p.st.state == 2, "after the wait")


@test("pings, and a server that falls silent")
def _():
    with pair().up() as p:
        need(p.both(), "data")
        p.s.heard.clear()
        p.wait(20500)
        need(p.s.heard == [PING, PING], p.s.heard)
        t = p.st.heard
        p.wait(30000)
        p.give(p.s.seal(PING))
        need(p.st.heard > t and p.st.state == 2, "a ping counts")
        p.wait(59000)
        need(p.st.state == 2, "too early")
        p.wait(2000)
        need(p.st.state == 1 or p.s.peer_sid, "")
        p.wait(1500)
        need(p.st.state == 2 and p.both(), "up again")
    for lines, push, every in (("ping 3", "", 10), ("ping 3", None, 3), ("", None, 10), ("keepalive 4 20", None, 4), ("ping 0", None, 0)):
        with pair(server(pushes=[(PUSH if push is not None else PUSH.replace(",ping 10,ping-restart 60", "")) + ",peer-id 7,cipher AES-256-GCM"]), lines).up() as p:
            p.s.heard.clear()
            p.wait(12500)
            need(p.s.heard.count(PING) == (12500 // (every * 1000) if every else 0), "%s %s: %d pings" % (lines, push, p.s.heard.count(PING)))


@test("our leave")
def _():
    with pair(server(pushes=[PUSH + ",peer-id 7,cipher AES-256-GCM,protocol-flags cc-exit"])).up() as p:
        p.s.heard.clear()
        p.go(p.c.bye())
        need(p.s.heard == ["EXIT"], p.s.heard)
    with pair().up() as p:
        p.s.heard.clear()
        p.go(p.c.bye())
        need(p.s.heard == [OCC + b"\x06"], p.s.heard)
    with pair(tcp=True).up() as p:
        need(p.c.bye() == [], "over TCP the end of the connection says it")
    with pair() as p:
        need(p.c.bye() == [], "before the start")


# ------------------------------------------------------------ the rest


@test("the MTU keeps every outer packet at 1492 bytes or less")
def _():
    n = 0
    for tcp in (False, True):
        for cipher in ("AES-256-GCM", "AES-128-CBC", "AES-256-CBC"):
            for auth in HASH if "CBC" in cipher else ["SHA1"]:
                for comp, line in ((None, ""), ("lzo", "comp-lzo no"), ("stub", "compress"), ("stub-v2", "compress stub-v2")):
                    for peer in (None, 7):
                        with pair(server(cipher=cipher, auth=auth, comp=comp, peer=peer), "data-ciphers %s\n%s" % (cipher, line), tcp=tcp).up() as p:
                            m = p.st.mtu
                            size = lambda k: len(p.c.send(inner(k))[0]) + 40 + (34 if tcp else 8)
                            need(size(m) <= 1492 < size(m + 1), "%s %s %s: %d gives %d, one more %d" % (cipher, auth, line, m, size(m), size(m + 1)))
                            n += 1
    for lines, push, most in (("mssfix 1300", "", 1300), ("link-mtu 1200", "", 1200), ("mssfix 1348 mtu", "", 1300), ("mssfix 0", "", 1444), ("", ",link-mtu 1000", 1000)):
        with pair(server(pushes=[PUSH + ",cipher AES-256-GCM,peer-id 7" + push]), lines).up() as p:
            need(len(p.c.send(inner(p.st.mtu))[0]) == most, "%s%s: %d" % (lines, push, p.st.mtu))
    for push, mtu in ((",tun-mtu 1300", 1300), (",tun-mtu 100", 576), (",tun-mtu 9000", 1420)):
        with pair(server(pushes=[PUSH + ",cipher AES-256-GCM,peer-id 7" + push])).up() as p:
            need(p.st.mtu == mtu, "%s: %d" % (push, p.st.mtu))
    return "%d kinds" % n


@test("a hello and its answer")
def _():
    s = server()
    c = Core(exe)
    hello = c.call(b"H")[0]
    need(len(hello) == 14 and hello[0] == 56 and hello != c.call(b"H")[0], hello.hex())
    answer = s.take(hello)[0]

    def right(p):
        c.call(b"R", hello + p)
        return c.said

    need(right(answer) and right(answer + b"more"), "the true answer")
    need(not any(right(answer[:n]) for n in range(len(answer))), "cut")
    need(not right(s.pack(RESET_S, 0, acks=[0], peer=os.urandom(8), number=0)) and not right(s.pack(RESET_S, 0, acks=[], number=0)), "for somebody else")
    need(not right(bytes([RESET_S << 3]) + bytes(8) + b"\xff" + bytes(20)), "too many")
    need(c.close() == 0, "exit")


@test("thousands of sessions and hostile packets need no more memory")
def _():
    s = server()
    with pair(s, conf=s.file()) as p:
        def work(n):
            for _ in range(n):
                p.start()
                need(p.st.state == 2, "state")
                k = s.keys[0]
                p.give(s.soft_reset())
                for i in range(6):
                    p.c.network(s.pack(CONTROL, 1, os.urandom(1000), number=s.keys[1].next_out + 2 + i, acks=[]))
                    p.c.network(os.urandom(random.randrange(1, 1500)))
                p.give(s.say("x" * 8000))
                p.c.network(s.pack(CONTROL, 1, os.urandom(100)))
        work(60)
        a = p.c.memory()
        work(500)
        b = p.c.memory()
        need(b - a < 1500000, "%d bytes more" % (b - a))
        return "500 sessions, %d KB more" % ((b - a) // 1024)


def one(name):
    t = time.monotonic()
    try:
        note, ok = tests[name]() or "", True
    except (AssertionError, RuntimeError) as e:
        tb = traceback.extract_tb(e.__traceback__)
        note, ok = "%s (line %s)" % (e, ", ".join(str(f.lineno) for f in tb if f.filename.endswith("rules.py"))), False
    except Exception:
        note, ok = traceback.format_exc(), False
    return name, ok, note, time.monotonic() - t


def main():
    t = time.monotonic()
    names = [n for n in tests if not only or any(o in n for o in only)]
    bad = []
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("KNET_CLIENTS", "8"))) as ex:
        for name, ok, note, took in ex.map(one, names):
            print("%-4s %s%s [%.0f s]" % ("ok" if ok else "FAIL", name, " - " + note if note else "", took), flush=True)
            bad += [] if ok else [name]
    if Core.finish():
        bad.append("end")
    print("%d tests, %d failed, %.0f s" % (len(names), len(bad), time.monotonic() - t))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
