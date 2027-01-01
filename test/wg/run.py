# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Holds the runtime's primitives against Python and published vectors, the .conf
reader against good and hostile files, and the protocol against BoringTun
(Cloudflare's WireGuard) on 127.0.0.1. No adapter, no real clock in the core.

  run.py <wgtest.exe> <wgpeer.exe> [--speed]
"""
import base64, ctypes, hashlib, hmac, os, random, socket, struct, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
exe, peer_exe = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
hidden = subprocess.CREATE_NO_WINDOW
sys.stdout.reconfigure(encoding="utf-8")
rng = random.Random(1)
bad = []


def check(name, ok, note=""):
    print(("ok   " if ok else "FAIL ") + name + (" " + str(note) if note else ""), flush=True)
    if not ok:
        bad.append(name)


# --- X25519 in Python (RFC 7748), a second opinion on ring --------------------

P = 2**255 - 19


def x25519(k, u):
    k = int.from_bytes(k, "little") & ~(7 | 128 << 248) | 64 << 248
    x1 = int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        da, cb = d * a, c * b
        aa, bb = a * a, b * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public(private):
    return x25519(private, (9).to_bytes(32, "little"))


def new_key():
    return bytes(rng.randrange(256) for _ in range(32))


def b64(b):
    return base64.b64encode(b).decode()


def blake(data, **kw):
    return hashlib.blake2s(data, **kw).digest()


def run_file(mode, lines):
    path = os.path.join(here, "cases.txt")
    with open(path, "w", newline="\n") as f:
        f.write("".join(x + "\n" for x in lines))
    r = subprocess.run([exe, mode, path], capture_output=True, timeout=300, creationflags=hidden)
    os.remove(path)
    return r.returncode, r.stdout.decode("utf-8", "replace").replace("\r", "").split("\n")[:-1]


# --- the primitives -----------------------------------------------------------

def prims():
    lines, want = [], []

    def add(op, a, b, answer):
        lines.append("%s %s %s" % (op, a.hex() or "-", b.hex() or "-"))
        want.append(answer)

    def data(most):
        return bytes(rng.randrange(256) for _ in range(rng.randint(0, most)))

    add("h", b"abc", b"", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    for n in list(range(0, 200, 7)) + [63, 64, 65, 127, 128, 129]:
        a, b = os.urandom(n), data(150)
        add("h", a, b, blake(a + b).hex())
        key = os.urandom(rng.randint(1, 32))
        add("m", key, a, blake(a, key=key, digest_size=16).hex())
        key = os.urandom(rng.choice([0, 1, 16, 32, 63, 64, 65, 100]))
        add("H", key, a, hmac.new(key, a, hashlib.blake2s).hexdigest())
    add("m", b"", b"x", "refused")
    add("m", bytes(33), b"x", "refused")
    for _ in range(60):
        k, other = new_key(), new_key()
        add("p", k, b"", public(k).hex())
        add("x", k, public(other), x25519(k, public(other)).hex())
        u = new_key()  # any 32 bytes are a point, high bit ignored
        add("x", k, u, x25519(k, u).hex())
    for low in (0, 1, P - 1, P, P + 1):
        add("x", new_key(), low.to_bytes(32, "little"), "zero")
    base = (9).to_bytes(32, "little")
    add("i", base, struct.pack(">H", 1), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    add("i", base, struct.pack(">H", 1000), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    code, got = run_file("prims", lines)
    wrong = [(l[:60], w, g) for l, w, g in zip(lines, want, got) if w != g]
    check("primitives agree with Python and the RFC vectors, %d cases" % len(lines), code == 0 and len(got) == len(want) and not wrong, wrong[:3] or "")

    # timestamps: seconds and nanos in, never backwards
    asked = [(100, 5), (100, 5), (99, 999999999), (100, 1), (101, 0), (50, 0), (101, 999999999), (101, 3), (-5, -1), (200, 2000000000)]
    code, got = run_file("prims", ["t %s %s" % (struct.pack("<q", s).hex(), struct.pack("<q", n).hex()) for s, n in asked])
    stamps = [bytes.fromhex(x) for x in got]
    check("TAI64N stamps only rise", code == 0 and len(stamps) == len(asked) and all(a < b for a, b in zip(stamps, stamps[1:])) and stamps[0] == struct.pack(">QI", 0x400000000000000A + 100, 5), got[:4])


# --- the .conf reader ----------------------------------------------------------

def conf_text(private, peer, psk=None, allowed="0.0.0.0/0, ::/0", extra="", peer_extra="", address="10.2.0.2/32, fd00::2/128"):
    s = "[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = 10.2.0.1\n%s\n[Peer]\nPublicKey = %s\n" % (b64(private), address, extra, b64(peer))
    if psk:
        s += "PresharedKey = %s\n" % b64(psk)
    return s + "AllowedIPs = %s\nEndpoint = 127.0.0.1:51820\n%s" % (allowed, peer_extra)


def confs():
    k, p = new_key(), public(new_key())
    good = conf_text(k, p)
    cases = []

    def add(name, text, want):
        cases.append((name, text if isinstance(text, bytes) else text.encode(), want))

    full = "ok host=127.0.0.1 port=51820 mtu=1420 keepalive=0 address=10.2.0.2/32,fd00::2/128, dns=10.2.0.1, allowed=2 psk=no state=yes ignored="
    add("plain", good, full)
    add("CRLF and BOM", b"\xef\xbb\xbf" + good.replace("\n", "\r\n").encode(), full)
    add("comments, tabs, any case, unknown keys", "# top\n" + good.replace("PrivateKey = ", "\tprivatekey\t=\t").replace("[Peer]", "[PEER] # there").replace("DNS = 10.2.0.1", "DNS = 10.2.0.1, lan.example # search\nListenPort = 5\nTable = off\nSomethingNew = 1 2 3"), full)
    add("commands ignored and told", conf_text(k, p, extra="PostUp = calc.exe\nPreUp = rm -rf /\nPostDown = x\npredown=y\nPostUp = again"), full + "PostUp, PreUp, PostDown, PreDown")
    add("everything set", conf_text(k, p, psk=new_key(), extra="MTU = 1280", peer_extra="PersistentKeepalive = 25", allowed="10.0.0.0/8,,  ::/0 ,1.2.3.4"),
        "ok host=127.0.0.1 port=51820 mtu=1280 keepalive=25 address=10.2.0.2/32,fd00::2/128, dns=10.2.0.1, allowed=3 psk=yes state=yes ignored=")
    add("v6 endpoint", good.replace("127.0.0.1:51820", "[2001:db8::1]:443"), full.replace("host=127.0.0.1 port=51820", "host=2001:db8::1 port=443"))
    add("name endpoint", good.replace("127.0.0.1:51820", "vpn-01.example.net:51820"), full.replace("host=127.0.0.1", "host=vpn-01.example.net"))
    add("keepalive off", good + "PersistentKeepalive = off\n", full)
    add("peer key of small order", conf_text(k, bytes(32)), full.replace("state=yes", "state=no"))

    errors = {
        "empty": b"", "only a comment": "# nothing\n", "binary": b"\x00\x01\x02", "UTF-16": good.encode("utf-16"),
        "too big": good + "#" * 70000, "no private key": good.replace("PrivateKey", "Other"), "no peer": good.split("[Peer]")[0],
        "no public key": good.replace("PublicKey", "Other"), "no endpoint": good.replace("Endpoint", "Other"),
        "no allowed": good.replace("AllowedIPs", "Other"), "no address": good.replace("Address", "Other"),
        "two peers": good + "[Peer]\nPublicKey = %s\n" % b64(p), "two interfaces": good + "[Interface]\n",
        "odd part": good + "[Script]\n", "before any part": "PrivateKey = x\n" + good, "no equals": good + "hello\n",
        "short key": good.replace(b64(k), b64(k[:31])), "long key": good.replace(b64(k), b64(k + b"x")),
        "bad key letters": good.replace(b64(k), "!" * 43 + "="), "key with stray bits": good.replace(b64(k), "A" * 42 + "B="),
        "key twice": good.replace("[Peer]", "PrivateKey = %s\n[Peer]" % b64(k)), "bad preshared": good + "PresharedKey = abc\n",
        "bad address": good.replace("10.2.0.2/32", "10.2.0.256/32"), "bad bits": good.replace("10.2.0.2/32", "10.2.0.2/33"),
        "bad allowed": good.replace("::/0", "::/129"), "allowed not an address": good.replace("::/0", "example.com/8"),
        "too many allowed": good.replace("::/0", ",".join("10.0.%d.%d" % (i // 256, i % 256) for i in range(300))),
        "endpoint without port": good.replace(":51820", ""), "port 0": good.replace(":51820", ":0"), "port too high": good.replace(":51820", ":65536"),
        "bare v6 endpoint": good.replace("127.0.0.1:51820", "2001:db8::1:443"), "host with space": good.replace("127.0.0.1:51820", "a b:1"),
        "host number": good.replace("127.0.0.1:51820", "127.1:5"), "mtu small": good.replace("[Peer]", "MTU=100\n[Peer]"),
        "mtu huge": good.replace("[Peer]", "MTU=99999999999999999999\n[Peer]"), "keepalive word": good + "PersistentKeepalive = often\n",
        "UTF-8 in host": good.replace("127.0.0.1", "h\u00f6st"), "latin-1 in host": good.encode().replace(b"127.0.0.1", b"h\xf6st"),
    }
    for name, text in errors.items():
        add(name, text, "error")
    fixed = len(cases)
    alphabet = b"[]=:/,.#\n\r \t0123456789abcdefABCDEF+-_\xff\xc3\x00" + b"InterfacePeerKeyAddress"
    seed = conf_text(k, p, psk=new_key(), extra="MTU = 1400\nPostUp = a", peer_extra="PersistentKeepalive = 25").encode()
    for _ in range(30000):
        b = bytearray(seed)
        for _ in range(rng.randint(1, 8)):
            i = rng.randrange(len(b) + 1)
            how = rng.randrange(5)
            if how == 0:
                b[i:i] = bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 5)))
            elif how == 1:
                del b[i:i + rng.randint(1, 30)]
            elif how == 2 and i < len(b):
                b[i] = rng.randrange(256)
            elif how == 3:
                b = b[:i]
            else:
                b[i:i] = b[rng.randrange(len(b) + 1):][:rng.randint(1, 100)]
        cases.append(("random", bytes(b), None))
    code, got = run_file("confs", [c[1].hex() for c in cases])
    check(".conf reader never dies, %d files (%d by hand)" % (len(cases), fixed), code == 0 and len(got) == len(cases), "exit %d, %d answers" % (code, len(got)))
    wrong = [(n, g) for (n, _, w), g in zip(cases, got) if w is not None and (not g.startswith("error ") if w == "error" else g != w)]
    check(".conf reader says what it should", not wrong, wrong[:5] or "")
    odd = [g for g in got if not (g.startswith("ok ") or (g.startswith("error ") and g.endswith(".") and g.count(". ") == 0))]
    secrets = [g for g in got if b64(k) in g]
    check("every refusal is one sentence without a key", not odd and not secrets, odd[:3] or "")
    if "--errors" in sys.argv:
        for (n, _, w), g in zip(cases[:fixed], got):
            print("     %-24s %s" % (n, g[:110]))


# --- the protocol ---------------------------------------------------------------

class Side:
    def __init__(self, program, *args):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.proc = subprocess.Popen([program, *args, str(port)], stdout=subprocess.PIPE, creationflags=hidden)
        assert self.proc.stdout.readline().strip() == b"ready"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.connect(("127.0.0.1", port))
        self.sock.settimeout(60)
        self.status = (0,) * 6
        self.extra = None

    def ask(self, cmd, body=b""):
        """The datagrams and packets this one command brought out."""
        self.sock.send(cmd + body)
        net, packets, self.errors = [], [], []
        while True:
            m = self.sock.recv(70000)
            tag, data = m[:1], m[1:]
            if tag == b"n":
                net.append(data)
            elif tag == b"p":
                packets.append(data)
            elif tag == b"x":
                self.errors.append(data.decode())
            elif tag in (b"f", b"b"):
                self.extra = struct.unpack("<%dq" % (len(data) // 8), data)
            elif tag == b"e":
                if data:
                    self.status = struct.unpack("<6q", data)
                return net, packets
            elif tag == b".":
                return net, packets
            else:
                raise RuntimeError("the harness said %r" % m[:40])

    def stop(self):
        try:
            self.ask(b"Q")
            self.proc.wait(5)
        except Exception:
            pass
        if self.proc.poll() is None:
            self.proc.kill()


class Link:
    """knet's core on one side, BoringTun on the other, this script the wire."""

    def __init__(self, a, b):
        self.a, self.b = a, b

    def start(self, psk=None, load=False, peer_client=None, peer_psk=..., server=None, allowed="0.0.0.0/0, ::/0", extra="", peer_extra=""):
        self.client, self.server = new_key(), new_key()
        text = conf_text(self.client, public(server or self.server), psk, allowed, extra, peer_extra)
        self.first = self.a.ask(b"c", text.encode())[0]
        psk2 = psk if peer_psk is ... else peer_psk
        self.peer_setup = self.server + (peer_client or public(self.client)) + (psk2 or bytes(32)) + bytes([load])
        self.restart_peer()

    def restart_peer(self):
        self.b.ask(b"c", self.peer_setup)

    def up(self):
        return self.a.status[0] == 1

    def wait(self, seconds):
        """Time passes for knet. What it then wants to send."""
        net, _ = self.a.ask(b"T", struct.pack("<q", int(seconds * 1000)))
        return net

    def to_peer(self, datagrams):
        back, packets = [], []
        for d in datagrams:
            n, p = self.b.ask(b"N", d)
            back += n
            packets += p
        return back, packets

    def to_knet(self, datagrams):
        out, packets = [], []
        for d in datagrams:
            n, p = self.a.ask(b"N", d)
            out += n
            packets += p
        return out, packets

    def settle(self, from_knet):
        """Carries everything both ways until it is quiet. Packets at each end."""
        at_peer, at_knet = [], []
        while from_knet:
            back, p = self.to_peer(from_knet)
            at_peer += p
            from_knet, p = self.to_knet(back)
            at_knet += p
        return at_peer, at_knet

    def connect(self):
        net, _ = self.a.ask(b"C")
        self.settle(net)
        return self.up()

    def send(self, packet):
        net, _ = self.a.ask(b"A", packet)
        return net

    def peer_send(self, packet):
        net, _ = self.b.ask(b"A", packet)
        return net


def ip4(n, src="10.2.0.2", dst="1.1.1.1"):
    body = os.urandom(n - 20)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, n, 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst)) + body


def ip6(n, src="fd00::2", dst="2606:4700::1111"):
    return struct.pack(">IHBB", 6 << 28, n - 40, 17, 64) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + os.urandom(n - 40)


def out(n=100):
    return ip4(n)


def back(n=100):
    return ip4(n, "1.1.1.1", "10.2.0.2")


def padded(n, mtu=1420):
    return min((n + 15) // 16 * 16, mtu)


def data_both_ways(l, label):
    ok, wrong = True, []
    for n in [20, 21, 63, 64, 65, 576, 1279, 1280, 1409, 1419, 1420]:
        p = out(n)
        d = l.send(p)
        _, got = l.to_peer(d)
        if not (len(d) == 1 and d[0][0] == 4 and len(d[0]) == 32 + padded(n) and got == [p]):
            wrong.append(("out", n, [len(x) for x in d]))
        p = back(n)
        _, got = l.to_knet(l.peer_send(p))
        if got != [p]:
            wrong.append(("back", n, len(got)))
    for n in [40, 100, 1420]:
        p, q = ip6(n), ip6(n, "2606:4700::1111", "fd00::2")
        _, got = l.to_peer(l.send(p))
        _, got2 = l.to_knet(l.peer_send(q))
        if got != [p] or got2 != [q]:
            wrong.append(("v6", n))
    check(label + ": data both ways, IPv4 and IPv6, padded to 16", not wrong, wrong[:4] or "")


def protocol(l):
    a, b = l.a, l.b

    l.start()
    net, _ = a.ask(b"C")
    first = net
    reply, _ = l.to_peer(net)
    confirm, _ = l.to_knet(reply)
    check("handshake: 148 bytes out, 92 back, then a keepalive", [len(x) for x in first] == [148] and [len(x) for x in reply] == [92] and [len(x) for x in confirm] == [32] and l.up(), (b.errors, l.up()))
    check("mac2 is zero without a cookie", first[0][132:] == bytes(16))
    l.to_peer(confirm)
    data_both_ways(l, "no preshared key")

    l.start(psk=new_key())
    check("handshake with a preshared key", l.connect())
    data_both_ways(l, "preshared key")

    l.start()
    d = l.send(out(200))
    check("a packet before the handshake waits, an initiation goes out", [len(x) for x in d] == [148])
    at_peer, _ = l.settle(d)
    check("the waiting packet goes through after it", len(at_peer) == 1 and len(at_peer[0]) == 200)

    # replays and reordering
    held = l.peer_send(back(300))
    _, one = l.to_knet(held)
    _, two = l.to_knet(held)
    check("a replayed datagram is dropped", len(one) == 1 and two == [])
    sent = [back(64 + i) for i in range(400)]
    wire = [l.peer_send(p)[0] for p in sent]
    mixed = wire[:]
    rng.shuffle(mixed)
    _, got = l.to_knet(mixed)
    _, again = l.to_knet(mixed)
    check("400 datagrams in any order arrive once each", sorted(got) == sorted(sent) and again == [])
    sent = [out(64 + i) for i in range(100)]
    wire = [l.send(p)[0] for p in sent]
    rng.shuffle(wire)
    _, got = l.to_peer(wire)
    check("and the other way", sorted(got) == sorted(sent), len(got))
    old = l.peer_send(back(100))
    edge = [l.peer_send(back(100))[0] for _ in range(3)]
    for _ in range(8125):
        l.to_knet(l.peer_send(back(40)))
    newest = l.peer_send(back(100))
    l.to_knet(newest)
    _, too_old = l.to_knet(old)
    _, inside = l.to_knet(edge[2:])
    check("window: 8,128 behind is refused, an unseen one inside is taken", too_old == [] and len(inside) == 1, (len(too_old), len(inside)))
    _, again = l.to_knet(newest + edge[2:])
    check("nothing is taken twice after the window has turned", again == [])

    # loss
    arrived = sum(len(l.to_peer(l.send(out(100)))[1]) for _ in range(100) if rng.random() < 0.7)
    lost = [l.peer_send(back(100)) for _ in range(100)]
    kept = [x[0] for x in lost if rng.random() < 0.7]
    _, got = l.to_knet(kept)
    check("with datagrams lost the rest still arrive", arrived > 50 and len(got) == len(kept), (arrived, len(got), len(kept)))

    l.start()
    lost_init, _ = a.ask(b"C")
    early = l.wait(4.9)
    second = l.wait(0.5)
    check("a lost initiation is sent again after 5 s plus jitter", early == [] and [len(x) for x in second] == [148] and second[0][8:40] != lost_init[0][8:40], [len(x) for x in second])
    reply, _ = l.to_peer(second)
    third = l.wait(5.4)
    _, _ = l.to_knet(reply)
    check("an answer to an older initiation is ignored", not l.up() and len(third) == 1)
    l.settle(third)
    check("the next try succeeds", l.up())

    l.start()
    net = l.send(out())
    tries = len(net)
    for _ in range(30):
        tries += len(l.wait(5.4))
    check("gives up after 90 s and drops what waited", 16 <= tries <= 18 and a.status[4] == 1, (tries, a.status[4]))
    net = l.send(out(150))
    at_peer, _ = l.settle(net)
    check("a later packet starts again", len(at_peer) == 1 and len(at_peer[0]) == 150)

    # rekey
    l.start()
    l.connect()
    old_down = l.peer_send(back(111))
    l.wait(121)
    p = out(222)
    net = l.send(p)
    check("after 120 s a packet goes out and a new handshake starts", [len(x) for x in net] == [256, 148], [len(x) for x in net])
    _, got = l.to_peer(net[:1])
    meanwhile = l.send(out(100))
    _, got2 = l.to_peer(meanwhile)
    check("the old session carries on while the new one is made", got == [p] and len(got2) == 1 and [x[0] for x in meanwhile] == [4])
    reply, _ = l.to_peer(net[1:])
    flying = l.peer_send(back(333))
    old_index = meanwhile[0][4:8]
    confirm, _ = l.to_knet(reply)
    l.to_peer(confirm)
    _, got = l.to_knet(old_down + flying)
    check("datagrams of the session before are still taken", [len(x) for x in got] == [111, 333], [len(x) for x in got])
    d = l.send(out(100))
    check("the new session is used", d[0][4:8] != old_index and len(l.to_peer(d)[1]) == 1)
    data_both_ways(l, "after a rekey")
    stale = l.peer_send(back(100))
    l.wait(30)  # this session: 30 s; the one before: 151 s
    l.wait(91)
    l.settle(l.send(out()))
    l.wait(60)
    _, got = l.to_knet(stale)
    check("a session older than 180 s takes nothing", got == [])

    l.start()
    l.connect()
    old = l.peer_send(back(100))
    l.wait(166)
    net, got = a.ask(b"N", l.peer_send(back(100))[0])
    check("receiving on a 166 s old session starts a handshake", len(got) == 1 and [len(x) for x in net] == [148], [len(x) for x in net])
    l.settle(net)
    l.start()
    l.connect()
    old = l.peer_send(back(100))
    l.wait(181)
    _, got = l.to_knet(old)
    net = l.send(out())
    check("after 180 s nothing goes in or out without a new handshake", got == [] and [len(x) for x in net] == [148] and not l.up(), [len(x) for x in net])

    l.start()
    l.connect()
    l.wait(6)  # two initiations are never closer than 5 s
    a.ask(b"L", struct.pack("<qq", 5, 1000))
    sizes = [len(x) for _ in range(6) for x in l.send(out(100))]
    check("the rekey message limit starts a handshake", sizes == [144] * 5 + [148, 144] or sizes == [144] * 5 + [148], sizes)
    l.start()
    l.connect()
    l.wait(6)
    a.ask(b"L", struct.pack("<qq", 1000, 4))
    sizes = [len(x) for _ in range(6) for x in l.send(out(100))]
    check("the reject message limit stops the session", sizes.count(144) == 3 and sizes.count(148) == 1, sizes)

    # keepalives and a silent peer
    l.start()
    l.connect()
    check("no keepalive on an idle tunnel", l.wait(30) == [])
    l.to_knet(l.peer_send(back()))
    early, due = l.wait(9.9), l.wait(0.2)
    check("a keepalive 10 s after data that got no answer", early == [] and [len(x) for x in due] == [32] and l.wait(30) == [])
    _, got = l.to_peer(due)
    check("the peer takes the keepalive", got == [] and b.errors == [], b.errors)
    l.start(peer_extra="PersistentKeepalive = 25\n")
    l.settle(l.first)
    check("PersistentKeepalive connects by itself", l.up())
    early, due = l.wait(24), l.wait(1)
    check("and sends one every 25 s", early == [] and [len(x) for x in due] == [32])
    l.to_peer(due)
    for _ in range(6):
        l.settle(l.wait(25))
    check("and keeps the session fresh past 180 s", l.up() and a.status[5] - a.status[1] < 120000)

    l.start()
    l.connect()
    l.restart_peer()
    d = l.send(out())
    _, got = l.to_peer(d)
    check("a restarted peer does not know the old session", got == [] and b.errors != [])
    early, due = l.wait(14.9), l.wait(0.2)
    check("15 s without an answer starts a handshake", early == [] and [len(x) for x in due] == [148])
    l.settle(due)
    check("and the tunnel is back", l.up() and len(l.to_peer(l.send(out()))[1]) == 1)

    # the timestamp when the clock goes back
    a.ask(b"W", struct.pack("<q", -86400))
    old_at = a.status[1]
    due = l.wait(121)
    l.settle(due + l.send(out()))
    check("the clock set back a day: the next handshake is still taken", a.status[1] != old_at and l.up(), b.errors)
    a.ask(b"W", struct.pack("<q", 0))

    # what may come out of the tunnel
    l.start(allowed="1.1.1.0/24, 2606:4700::/32")
    l.connect()
    for name, p in [("source outside AllowedIPs", ip4(100, "8.8.8.8", "10.2.0.2")), ("v6 source outside", ip6(100, "2001:db8::1", "fd00::2")),
                    ("not IP", bytes(64)), ("IPv4 longer than what came", back(200)[:100]), ("IPv6 longer than what came", ip6(300, "2606:4700::1", "fd00::2")[:100]),
                    ("header length too small", b"\x41" + back(100)[1:]), ("too short", back(100)[:19])]:
        _, got = l.to_knet(l.peer_send(p))
        check("dropped from the tunnel: " + name, got == [] and b.errors == [])
    p = back(60)
    _, got = l.to_knet(l.peer_send(p + bytes(36)))
    check("what follows the IP length is cut off", got == [p])
    _, got = l.to_knet(l.peer_send(back()))
    check("a source inside AllowedIPs passes", len(got) == 1)
    check("to the tunnel: destination outside AllowedIPs, too long, or not IP is dropped",
          l.send(ip4(100, "10.2.0.2", "8.8.8.8")) == [] and l.send(ip4(1421)) == [] and l.send(bytes(100)) == [] and l.send(b"\x45") == [])
    l.start(extra="MTU = 1280")
    l.connect()
    d = l.send(out(1275))
    check("the MTU of the file bounds padding and packets", len(d) == 1 and len(d[0]) == 32 + 1280 and l.send(out(1281)) == [])

    # wrong keys
    for name, kw in [("the server does not know us", {"peer_client": public(new_key())}), ("another server key", {"server": new_key()}),
                     ("another preshared key", {"psk": new_key(), "peer_psk": new_key()}), ("preshared key only here", {"psk": new_key(), "peer_psk": None})]:
        l.start(**kw)
        net, _ = a.ask(b"C")
        reply, _ = l.to_peer(net)
        l.to_knet(reply)
        check("no session when " + name, not l.up() and l.send(out()) == [])
    l.start()
    check("a handshake started by the server is ignored", l.to_knet(l.peer_send(back()))[0] == [] and not l.up())

    # cookie
    l.start(load=True)
    net, _ = a.ask(b"C")
    cookie, _ = l.to_peer(net)
    now_out, _ = l.to_knet(cookie)
    check("under load the peer answers with a cookie, nothing is sent at once", [len(x) for x in cookie] == [64] and cookie[0][0] == 3 and now_out == [], [len(x) for x in cookie])
    again = l.wait(5.4)
    check("the next initiation carries mac2", len(again) == 1 and again[0][132:] != bytes(16))
    l.settle(again)
    check("and is answered", l.up(), b.errors)

    mutations(l)


def mutations(l):
    a, b = l.a, l.b
    total = 0

    def fuzz(sample, count, seed):
        nonlocal total
        total += count
        net, packets = a.ask(b"F", struct.pack("<ii", count, seed) + sample)
        return a.extra[0], net, packets

    # a data datagram that has not been delivered yet
    l.start()
    l.connect()
    p = back(500)
    held = l.peer_send(p)[0]
    accepted, _, _ = fuzz(held, 60000, 11)
    accepted2 = 0
    for n in range(0, len(held)):
        net, packets = a.ask(b"N", held[:n])
        accepted2 += len(packets)
    total += len(held)
    _, got = l.to_knet([held])
    check("data: 60,000 mutations and every truncation give nothing", accepted == 0 and accepted2 == 0, (accepted, accepted2))
    check("and the true datagram still arrives after them", got == [p])

    # an answer to a handshake, held back
    l.start()
    net, _ = a.ask(b"C")
    reply = l.to_peer(net)[0][0]
    accepted, _, _ = fuzz(reply, 40000, 12)
    for n in range(0, len(reply)):
        a.ask(b"N", reply[:n])
    total += len(reply)
    untouched = not l.up()
    l.settle(l.to_knet([reply])[0])
    check("response: 40,000 mutations and truncations are refused, the true one is taken", accepted == 0 and untouched and l.up(), accepted)

    # a cookie reply, held back
    l.start(load=True)
    net, _ = a.ask(b"C")
    cookie = l.to_peer(net)[0][0]
    accepted, _, _ = fuzz(cookie, 30000, 13)
    again = l.wait(5.4)
    check("cookie reply: 30,000 mutations set no cookie", accepted == 0 and len(again) == 1 and again[0][132:] == bytes(16), accepted)

    # packets from the adapter side
    l.start()
    l.connect()
    for seed, sample in enumerate([out(1420), ip6(200)]):
        a.ask(b"G", struct.pack("<ii", 20000, 20 + seed) + sample)
        total += 20000
    d = l.send(out(100))
    check("40,000 mangled adapter packets, and the tunnel still works", len(d) == 1 and len(l.to_peer(d)[1]) == 1)
    # random datagrams of every kind and size
    for seed in range(4):
        accepted, _, _ = fuzz(struct.pack("<I", seed + 1) + os.urandom(150), 2500, 30 + seed)
        if accepted:
            check("random datagrams", False, accepted)
    a.ask(b"N", bytes([4, 0, 0, 0]) + os.urandom(65500))
    check("harness alive after %d hostile inputs" % total, a.proc.poll() is None and total >= 100000)


def private_bytes(proc):
    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32)] + [(n, ctypes.c_size_t) for n in
                    ("peak_ws", "ws", "peak_paged", "paged", "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile", "private")]
    c = Counters()
    c.cb = ctypes.sizeof(c)
    ask = ctypes.windll.psapi.GetProcessMemoryInfo
    ask.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    assert ask(int(proc._handle), ctypes.byref(c), c.cb)
    return c.private


def memory(l):
    """New states, handshakes and refused files over and over: nothing stays."""
    def round_(n):
        for i in range(n):
            l.start(psk=new_key(), peer_extra="PostUp = x\n")
            l.settle(l.a.ask(b"C")[0])
            l.settle(l.send(out(1420)))
            l.a.ask(b"c", b"[Interface]\nPrivateKey = no\n")
    round_(200)
    before = private_bytes(l.a.proc)
    round_(2000)
    grown = private_bytes(l.a.proc) - before
    check("2,000 more states and handshakes: memory flat", grown < 1 << 20, "%d KB" % (grown // 1024))


def speed(l):
    l.start()
    l.connect()
    packet = out(1420)
    for _ in range(3):
        count = 300000
        l.a.ask(b"B", struct.pack("<i", count) + packet)
        send_ms, both_ms, got = l.a.extra
        gbit = lambda ms: count * 1420 * 8 / (ms / 1000) / 1e9
        print("speed, 1420 byte packets, one thread: out %.2f Gbit/s (%.2f us), in %.2f Gbit/s (%.2f us), %d of %d opened"
              % (gbit(send_ms), send_ms * 1000 / count, gbit(both_ms - send_ms), (both_ms - send_ms) * 1000 / count, got, count), flush=True)
        check("well above 1 Gbit/s each way", got == count and gbit(send_ms) > 1.5 and gbit(max(both_ms - send_ms, 1)) > 1.5)


r = subprocess.run([exe, "overrun"], capture_output=True, timeout=30, creationflags=hidden)
check("the guard page the tests use really stops a read past the end", r.returncode != 0 and b"guarded" in r.stdout and b"NOT" not in r.stdout)
prims()
confs()
a, b = Side(exe, "serve"), Side(peer_exe)
try:
    link = Link(a, b)
    protocol(link)
    memory(link)
    if "--speed" in sys.argv:
        speed(link)
finally:
    a.stop()
    b.stop()
print("FAILED: " + ", ".join(bad) if bad else "all passed")
sys.exit(1 if bad else 0)
