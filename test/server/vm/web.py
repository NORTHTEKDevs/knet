# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""In the web namespace: the test site (knetc.Site), a UDP echo and a name server."""
import socket, struct, sys, threading, time
sys.path.insert(0, '/root/t')
from knetc import Site, exact

V4, V6 = '45.90.2.2', '2620:fe99:e::2'
NAMES = {
    'web.test': [V4, V6], 'v4only.test': [V4], 'big.test': [V4],
    'lo.test': ['127.0.0.1'], 'meta.test': ['169.254.169.254'], 'own.test': ['2620:fe99:f::2'],
    'own4.test': ['45.90.1.2'], 'lan.test': ['192.168.1.1', 'fd00::1'],
}


def answer(q, tcp):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode('latin1'))
        i += 1 + q[i]
    name, kind = '.'.join(labels).lower(), struct.unpack('>H', q[i + 1:i + 3])[0]
    question = q[12:i + 5]
    if name == 'silent.test':  # cut short over UDP, nothing over TCP
        if tcp:
            raise IndexError
        return q[:2] + b'\x83\x80\0\1\0\0\0\0\0\0' + question
    if name == 'big.test' and not tcp:
        return q[:2] + b'\x83\x80\0\1\0\0\0\0\0\0' + question
    want = {1: socket.AF_INET, 28: socket.AF_INET6}.get(kind)
    rows = [a for a in NAMES.get(name, []) if want == (socket.AF_INET6 if ':' in a else socket.AF_INET)]
    if name == 'big.test':
        rows = rows * 200
    body = b''.join(b'\xc0\x0c' + struct.pack('>HHIH', kind, 1, 5, 16 if ':' in a else 4)
                    + socket.inet_pton(want, a) for a in rows)
    rcode = 0 if name in NAMES else 3
    return q[:2] + struct.pack('>HHHHH', 0x8180 | rcode, 1, len(rows), 0, 0) + question + body


def udp(port, reply):
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.bind(('::', port))
    while True:
        d, a = u.recvfrom(65535)
        try:
            u.sendto(reply(d, a), a)
        except (OSError, IndexError):
            pass


kept = []


def dns_tcp():
    l = socket.create_server(('::', 53), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        c, _ = l.accept()
        try:
            r = answer(exact(c, struct.unpack('>H', exact(c, 2))[0]), True)
            c.sendall(struct.pack('>H', len(r)) + r)
        except IndexError:
            kept.append(c)
            continue
        except OSError:
            pass
        c.close()


# one socket per address, so that an answer leaves from the address that was asked
def udp_at(ip, port, reply):
    u = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, port))
    while True:
        d, a = u.recvfrom(65535)
        try:
            u.sendto(reply(d, a), a)
        except (OSError, IndexError):
            pass


for ip in (V4, V6):
    threading.Thread(target=udp_at, args=(ip, 7001, lambda d, a: a[0].encode() + b' ' + d), daemon=True).start()
    threading.Thread(target=udp_at, args=(ip, 53, lambda d, a: answer(d, False)), daemon=True).start()
threading.Thread(target=dns_tcp, daemon=True).start()
s = Site('::', 7000)
while True:
    time.sleep(3600)
