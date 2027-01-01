# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Reads the recording of the test machine's network card and says who talked to whom.
# No opinion of any program inside goes into it: these are the bytes that were on the wire.
import collections, ipaddress, os, struct, sys

GUEST4 = ipaddress.ip_address("10.0.2.15")
HOST4 = ipaddress.ip_address("10.0.2.2")
DNS4 = ipaddress.ip_address("10.0.2.3")

Packet = collections.namedtuple("Packet", "at out proto src sport dst dport size flags data")


def mark(path):
    """Where the recording is now: hand it to packets() to see only what came later."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def packets(path, since=0):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        end = "<" if head[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        f.seek(max(24, since))
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, usec, cap, _ = struct.unpack(end + "IIII", h)
            d = f.read(cap)
            if len(d) < cap:
                return
            p = parse(sec + usec / 1e6, d)
            if p:
                yield p


def parse(at, d):
    if len(d) < 14:
        return None
    out = d[6:12] == bytes.fromhex("5254004b4e54")
    kind = struct.unpack(">H", d[12:14])[0]
    ip = d[14:]
    if kind == 0x0806:
        return Packet(at, out, "arp", None, 0, None, 0, len(d), 0, b"")
    if kind == 0x0800 and len(ip) >= 20:
        n = (ip[0] & 15) * 4
        src, dst, proto = ipaddress.ip_address(ip[12:16]), ipaddress.ip_address(ip[16:20]), ip[9]
        total = struct.unpack(">H", ip[2:4])[0]
        if struct.unpack(">H", ip[6:8])[0] & 0x1FFF:
            return Packet(at, out, "fragment", src, 0, dst, 0, len(d), 0, b"")
        body = ip[n:total] if total >= n else ip[n:]
    elif kind == 0x86DD and len(ip) >= 40:
        src, dst, proto = ipaddress.ip_address(ip[8:24]), ipaddress.ip_address(ip[24:40]), ip[6]
        body = ip[40:]
        while proto in (0, 43, 60) and len(body) >= 8:
            proto, n = body[0], (body[1] + 1) * 8
            body = body[n:]
    else:
        return Packet(at, out, "type %04x" % kind, None, 0, None, 0, len(d), 0, b"")
    if proto == 6 and len(body) >= 20:
        sp, dp = struct.unpack(">HH", body[:4])
        return Packet(at, out, "tcp", src, sp, dst, dp, len(d), body[13], body[(body[12] >> 4) * 4:])
    if proto == 17 and len(body) >= 8:
        sp, dp = struct.unpack(">HH", body[:4])
        return Packet(at, out, "udp", src, sp, dst, dp, len(d), 0, body[8:])
    name = {1: "icmp", 58: "icmp6", 2: "igmp"}.get(proto, "ip %d" % proto)
    return Packet(at, out, name, src, 0, dst, 0, len(d), 0, body)


def name_asked(p):
    """The name in a plain DNS question, or nothing."""
    d = p.data
    if len(d) < 17 or p.dport != 53:
        return None
    out, i = [], 12
    while i < len(d) and d[i]:
        n = d[i]
        if n > 63 or i + 1 + n > len(d):
            return None
        out.append(d[i + 1:i + 1 + n].decode("latin-1"))
        i += 1 + n
    return ".".join(out)


def harmless(p):
    """What a closed network card may still do: find its neighbours and keep its address."""
    if p.proto == "arp":
        return True
    if p.proto == "udp" and p.sport in (67, 68) and p.dport in (67, 68):
        return True
    if p.proto == "udp" and p.sport in (546, 547) and p.dport in (546, 547):
        return True
    if p.proto == "icmp6" and p.data[:1] and 133 <= p.data[0] <= 137:
        return True
    if p.proto in ("igmp",) or (p.proto == "icmp6" and p.data[:1] and p.data[0] in (130, 131, 132, 143)):
        return True
    return False


def neighbours(address):
    """The home network: its own addresses, and those that everybody in it hears and no router passes on."""
    a = ipaddress.ip_address(address)
    return any(a.version == n.version and a in n for n in map(ipaddress.ip_network, ("10.0.2.0/24", "224.0.0.0/24", "239.255.0.0/16", "ff02::/16")))


def hangs_up(p):
    """Windows ends a connection from before: a TCP reset with nothing in it, to somebody who
    already talked to this address."""
    return p.proto == "tcp" and p.flags & 4 and not p.data


def is_ssh(p):
    return p.proto == "tcp" and 22 in (p.sport, p.dport) and HOST4 in (p.src, p.dst)


def left(path, since=0, allowed=()):
    """Everything that left the machine and is neither harmless, nor our own ssh, nor went to
    one of `allowed` (address, port). Answers {(proto, address, port): [packets, bytes, note]}."""
    out = {}
    allowed = {(str(a), int(b)) for a, b in allowed}
    for p in packets(path, since):
        if not p.out or harmless(p) or is_ssh(p) or hangs_up(p):
            continue
        if (str(p.dst), p.dport) in allowed:
            continue
        k = (p.proto, str(p.dst), p.dport)
        e = out.setdefault(k, [0, 0, ""])
        e[0] += 1
        e[1] += p.size
        if p.dport == 53 and p.proto == "udp" and not e[2]:
            e[2] = name_asked(p) or ""
    return out


def ciphers(d):
    """The ciphers a TLS hello offers, or nothing."""
    if len(d) < 80 or d[0] != 22 or d[5] != 1:
        return []
    i = 44 + d[43]
    n = struct.unpack(">H", d[i:i + 2])[0]
    return [d[k:k + 2].hex() for k in range(i + 2, min(i + 2 + n, len(d) - 1), 2)]


def opened(path, since, addresses):
    """The TCP connections the machine opened to one of these addresses: how many of them speak
    knet's own TLS, how many another one, and how many never said a word. Windows' own TLS, which
    its programs and curl.exe use, offers 18 or 20 ciphers in another order."""
    who = {}
    for p in packets(path, since):
        if p.out and p.proto == "tcp" and str(p.dst) in addresses:
            k = (str(p.dst), p.sport)
            if p.flags & 2:
                who.setdefault(k, "silent")
            if who.get(k) == "silent" and p.data:
                c = ciphers(p.data)
                who[k] = "knet" if len(c) == 10 and c[:3] == ["1302", "1301", "1303"] else "other"
    return tuple(list(who.values()).count(x) for x in ("knet", "other", "silent"))


def show(found):
    for (proto, addr, port), (n, size, note) in sorted(found.items(), key=lambda x: -x[1][1]):
        print("  %-5s %s:%d  %d packets, %d bytes %s" % (proto, addr, port, n, size, note))


if __name__ == "__main__":
    show(left(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0))
