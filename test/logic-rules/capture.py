# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Asks 1.1.1.1 ordinary public names and saves query, answer and the addresses
# this small parser reads out of the answer. Output: data/answers.txt
import socket, struct, os, ipaddress

def query(name, qtype, ident, edns):
    q = struct.pack('>HHHHHH', ident, 0x0100, 1, 0, 0, 1 if edns else 0)
    for label in name.split('.'):
        q += bytes([len(label)]) + label.encode()
    q += b'\0' + struct.pack('>HH', qtype, 1)
    if edns:
        q += b'\0' + struct.pack('>HHIH', 41, 1232, 0, 0)
    return q

def name_at(m, p):
    out, end = [], None
    while True:
        c = m[p]
        if c == 0:
            return '.'.join(out).lower(), end or p + 1
        if c >= 192:
            end = end or p + 2
            p = ((c & 63) << 8) | m[p + 1]
        else:
            out.append(m[p + 1:p + 1 + c].decode('latin-1'))
            p += 1 + c

def read(m):
    an, ns, ar = struct.unpack('>HHH', m[6:12])
    qname, p = name_at(m, 12)
    p += 4
    records = []
    for i in range(an + ns + ar):
        owner, p = name_at(m, p)
        t, c, ttl, n = struct.unpack('>HHIH', m[p:p + 10])
        records.append((i < an, owner, t, ttl, p + 10, n))
        p += 10 + n
    chain = [qname]
    for _ in range(16):
        for ans, owner, t, ttl, d, n in records:
            if ans and t == 5 and owner == chain[-1]:
                chain.append(name_at(m, d)[0])
                break
    addrs = []
    for ans, owner, t, ttl, d, n in records:
        if ans and owner in chain and t in (1, 28):
            raw = m[d:d + n]
            if t == 1:
                raw = bytes(10) + b'\xff\xff' + raw
            addrs.append(raw.hex())
    ttls = [r[3] for r in records if r[2] != 41]
    return records, addrs, ttls, len(chain)

asks = [('example.com', 1), ('example.com', 28), ('www.microsoft.com', 1), ('www.microsoft.com', 28),
        ('www.github.com', 1), ('www.cloudflare.com', 28), ('www.apple.com', 1), ('www.amazon.com', 1),
        ('google.com', 15), ('google.com', 16), ('cloudflare.com', 65), ('no-such-name-knet-test.example.com', 1),
        ('ipv4only.arpa', 28), ('WwW.WiKiPeDiA.OrG', 1)]
os.makedirs('data', exist_ok=True)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
with open('data/answers.txt', 'w', newline='\n') as f:
    for i, (name, qtype) in enumerate(asks):
        q = query(name, qtype, 0x1000 + i, i % 2 == 0)
        s.sendto(q, ('1.1.1.1', 53))
        a = s.recv(4096)
        records, addrs, ttls, chain = read(a)
        f.write('%s %s %s\n' % (q.hex(), a.hex(), ','.join(addrs) or '-'))
        print(name, qtype, 'bytes', len(a), 'rcode', a[3] & 15, 'records', len(records), 'chain', chain, 'addresses', len(addrs), 'ttl', min(ttls) if ttls else None, 'tc', (a[2] >> 1) & 1)
