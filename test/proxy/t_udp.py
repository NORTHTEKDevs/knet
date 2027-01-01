# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The packet process's side: UDP frames and connections that come as an
address with the name it was asked under."""
from lib import *

def echo(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    seen = []
    def run():
        while True:
            try:
                d, peer = s.recvfrom(65536)
            except ConnectionResetError:
                continue
            except OSError:
                return
            seen.append(peer[0])
            s.sendto(peer[0].encode() + b'|' + d, peer)
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1], seen

def to16(ip):
    return bytes(10) + b'\xff\xff' + socket.inet_aton(ip)

def frame(ip, port, data):
    return struct.pack('>H', len(data)) + to16(ip) + struct.pack('>H', port) + data

def read_frame(c):
    head = readn(c, 20)
    if len(head) < 20:
        return None
    return readn(c, struct.unpack('>H', head[:2])[0]), socket.inet_ntoa(head[14:18]), struct.unpack('>H', head[18:])[0]

sp = free_port()
server = reference(sp)
k = Knet().setup(sp, lan=0)
link = int(k.cmd('udplink'))
k.cmd('exit', 'site', 10, '::ffff:127.77.0.0', 112)
port, seen = echo('127.77.0.10')

def udp(ip, p):
    c = socket.create_connection(('127.0.0.1', link), 20)
    c.sendall(to16(ip) + struct.pack('>H', p))
    return readn(c, 1), c

for how in ('tunnel', 'direct'):
    if how == 'direct':
        k.cmd('rule', 2, '127.77.0.10', 2)
    status, c = udp('127.77.0.10', port)
    check(status == b'\0', f'{how}: status {status}')
    ok = 0
    for i, size in enumerate((0, 1, 1200, 9000, 60000)):
        c.sendall(frame('127.77.0.10', port, pattern(size)))
        got = read_frame(c)
        if got and got[0].partition(b'|')[2] == pattern(size) and got[1:] == ('127.77.0.10', port):
            ok += 1
    check(ok == 5, f'{how}: {ok}/5 datagrams came back')
    check(seen[-1].startswith('127.77.' if how == 'tunnel' else '127.0.'), f'{how}: the site sees {seen[-1]}')
    r = k.rows()[0]
    check(r['via'] == how and int(r['up']) > 70000 and int(r['down']) > 70000, f'{how}: row {r["via"]} {r["up"]} {r["down"]}')
    if how == 'direct':
        n = len(seen)
        other_port, other = echo('127.77.0.11')
        c.sendall(frame('127.77.0.11', other_port, b'x') + frame('127.77.0.10', port, b'y'))
        got = read_frame(c)
        check(got[0].endswith(b'|y') and not other, 'direct: a frame for somewhere else is dropped')
    c.close()
    check(settle(k) == 0, f'{how}: count 0')

k.cmd('rule', 2, '127.77.0.10', 3)
n = len(seen)
status, c = udp('127.77.0.10', port)
check(status == b'\x09' and readn(c, 1) == b'' and len(seen) == n, f'blocked: {status}')
status, c = udp('127.0.0.1', port)
check(status == b'\x03', f'this PC: {status}')
status, c = udp('192.168.77.77', 53)
check(status == b'\x09', f'lan off: {status}')
k.cmd('rule', 2, '127.77.0.10', 1)

# ends by itself when quiet, and by close all
k.cmd('set', 486, 1500)
status, c = udp('127.77.0.10', port)
t = time.time()
check(readn(c, 1) == b'' and time.time() - t < 5 and settle(k) == 0, f'quiet UDP ends after {time.time() - t:.1f} s')
k.cmd('set', 486, 0)
for how in (1, 2):
    k.cmd('rule', 2, '127.77.0.10', how)
    status, c = udp('127.77.0.10', port)
    k.cmd('endall')
    t = time.time()
    check(readn(c, 1) == b'' and time.time() - t < 5 and settle(k) == 0, f'close all ends a UDP flow ({how}) in {time.time() - t:.1f} s')

# a connection from the adapter: an address, and the name it was asked under
inner = int(k.cmd('inner'))
site = Site()
k.cmd('rule', 2, '127.77.0.10', 1)

def adapter(host, p, name):
    c = socket.create_connection(('127.0.0.1', inner), 20)
    c.sendall(f'{host} {p} {name}\n'.encode())
    line = b''
    while not line.endswith(b'\n'):
        line += c.recv(1)
    return int(line), c

status, c = adapter(site.ip, site.port, 'site.test')
check(status == 0 and http_on(c).startswith(b'127.77.'), 'adapter connection works')
c.close()
check(settle(k) == 0, 'adapter count 0')
r = k.rows(True)[0]
check(r['host'] == 'site.test' and r['program'] == 'adapter-test.exe', f'shown by name: {r["host"]} {r["program"]}')
k.cmd('rule', 2, 'site.test', 3)
before = len(site.peers)
status, c = adapter(site.ip, site.port, 'site.test')
check(status == 9 and len(site.peers) == before, f'a rule by name applies to the address: {status}')
status, c = adapter(site.ip, site.port, 'other.test')
check(status == 0, 'another name is not caught')
c.close()
status, c = adapter('127.0.0.1', site.port, 'site.test')
check(status == 3, f'a name cannot make this PC reachable: {status}')

# tunnel down
server.kill()
time.sleep(0.3)
n = len(seen)
status, c = udp('127.77.0.10', port)
check(status == b'\x08' and len(seen) == n, f'tunnel down: {status}')
status, c = adapter(site.ip, site.port, 'other.test')
check(status == 8, f'tunnel down, adapter: {status}')
check(settle(k) == 0, 'count 0')
check(k.alive(), 'alive')
done()
