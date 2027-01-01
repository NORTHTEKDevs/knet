# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The core against the real free servers, gently: one connection at a time, two
gateways of Riseup and a few relays of VPN Gate, one name asked through each.
It prints countries, never an address or a name of a server.

python -P -E live.py ovpntest.exe        KNET_RELAYS: how many relays, 8 at most"""
import base64, csv, io, json, os, random, socket, struct, sys, time, urllib.request

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from core import *

exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
relays = min(8, int(os.environ.get("KNET_RELAYS", "8")))


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=40) as r:
        return r.read(8 << 20).decode("utf-8", "replace")


def visit(text, host, port, tcp, user=""):
    """connects, asks one name through it, leaves. What happened, and whether it worked"""
    c = Core(exe)
    try:
        made = c.conf(text, user, user)
        if not made.startswith("ok"):
            return made, False
        t = time.monotonic()
        try:
            l = Link(c, host, port, tcp, 6)
        except OSError:
            return "no connection", False
        l.start()
        if not l.up(12):
            return c.status.says or "it takes too long", False
        up, name = time.monotonic() - t, next((d for d in c.status.dns if d[10:12] == b"\xff\xff"), None)
        if name is None:
            return "up without a name server", False
        # any port and number, so that only the true answer fits
        ident, port = random.randrange(65536), random.randrange(20000, 60000)
        ask = udp4(c.status.ip(), socket.inet_ntoa(name[12:]), port, 53, question("example.com", ident))
        t, found = time.monotonic(), []

        def answered():
            for p in c.inner:
                a = udp4_read(p)
                if a and a[3] == port and a[4][:2] == struct.pack(">H", ident) and a[4][2] & 128 and struct.unpack(">H", a[4][6:8])[0]:
                    found.append(a)
            c.inner.clear()
            return bool(found)

        for _ in range(3):
            l.send(ask)
            if l.until(answered, 2.5):
                break
        took, s = time.monotonic() - t, c.status
        l.bye()
        return "up in %.2f s, %s, %s, MTU %d, the name answered %s, %d bytes in all" % (
            up, "TCP" if tcp else "UDP", CIPHERS[s.cipher], s.mtu, "after %.2f s" % took if found else "NOT", l.bytes), bool(found)
    finally:
        c.close()


def riseup():
    base = "https://api.black.riseup.net/3/"
    ca, both = get("https://black.riseup.net/ca.crt"), get(base + "cert")
    at = both.index("-----BEGIN CERTIFICATE")
    gates = json.loads(get(base + "config/eip-service.json"))["gateways"]
    random.shuffle(gates)
    bad = 0
    for g, tcp in zip(gates, (False, True)):
        text = "client\ndev tun\nproto %s\nremote %s 1194\nremote-cert-tls server\ncipher AES-256-GCM\nauth SHA512\ntls-version-min 1.2\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n" % (
            "tcp" if tcp else "udp", g["ip_address"], ca, both[at:], both[:at])
        what, ok = visit(text, g["ip_address"], 1194, tcp)
        print("%-4s Riseup, %s: %s" % ("ok" if ok else "FAIL", g.get("location"), what), flush=True)
        bad += not ok
    return bad


def volunteers():
    lines = get("https://www.vpngate.net/api/iphone/").splitlines()
    head = lines[1].lstrip("#").split(",")
    rows = [dict(zip(head, r)) for r in csv.reader(io.StringIO("\n".join(lines[2:]))) if len(r) == len(head)]
    files = [(r, base64.b64decode(r["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")) for r in rows]
    # the reader takes every one of them
    c, unread = Core(exe), 0
    for _, text in files:
        unread += not c.conf(text).startswith("ok ")
    c.close()
    print("%-4s VPN Gate: %d files, %d of them not read" % ("FAIL" if unread or not files else "ok", len(files), unread))
    # the university's own, some over UDP, and the best of the others
    mine = [f for f in files if "Academic" in f[0]["Operator"]]
    udp = [f for f in files if "\nproto udp" in f[1]]
    rest = sorted((f for f in files if f not in mine and f not in udp), key=lambda f: -int(f[0]["Score"] or 0))
    random.shuffle(mine)
    random.shuffle(udp)
    todo, good = [], 0
    for i in range(relays):
        for pool in ([mine, rest, udp][i % 3], rest, mine):
            if pool:
                todo.append(pool.pop(0))
                break
    for row, text in todo:
        where = text[text.index("\nremote ") + 8:].split("\n")[0].split()
        what, ok = visit(text, where[0], int(where[1]), "\nproto tcp" in text, "vpn")
        print("     %s VPN Gate, %s: %s" % ("works " if ok else "no use", row["CountryShort"], what), flush=True)
        good += ok
    # most of them never work at any one moment
    if todo:
        print("%-4s VPN Gate: %d of %d relays carried a question" % ("ok" if good else "FAIL", good, len(todo)))
    return bool(unread) + (bool(todo) and not good)


if __name__ == "__main__":
    failed = riseup() + volunteers()
    failed += Core.finish()
    print("%s the real servers" % ("FAIL" if failed else "ok  "))
    sys.exit(1 if failed else 0)
