# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Speed of the whole. Loopback (a site on 127.77.0.10): what knet itself can
carry and what it adds. Then the real internet with the program's own speed test."""
import socket
import statistics
import threading
import time

from common import *

SITE = '127.77.0.10'
CHUNK = bytes(1 << 18)
TOTAL = 400 << 20


def site():
    l = socket.socket()
    l.bind((SITE, 0))
    l.listen(64)

    def serve(c):
        try:
            head = c.recv(1)
            if head == b'D':
                n = int.from_bytes(c.recv(8), 'big')
                while n > 0:
                    c.sendall(CHUNK[:min(n, len(CHUNK))])
                    n -= len(CHUNK)
            elif head == b'U':
                buf = bytearray(1 << 18)
                got = 0
                while k := c.recv_into(buf):
                    got += k
                c.sendall(got.to_bytes(8, 'big'))
            elif head == b'S':
                c.sendall(b'x' * 1000)
        except OSError:
            pass
        c.close()

    def accept():
        while True:
            c, _ = l.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return l.getsockname()[1]


def open_(port):
    return socks(port, SITE, sport) if port else socket.create_connection((SITE, sport), 10)


def down(port, n):
    s = open_(port)
    s.sendall(b'D' + n.to_bytes(8, 'big'))
    buf, got = bytearray(1 << 18), 0
    while got < n:
        k = s.recv_into(buf)
        assert k, got
        got += k
    s.close()


def up(port, n):
    s = open_(port)
    s.sendall(b'U')
    sent = 0
    while sent < n:
        s.sendall(CHUNK)
        sent += len(CHUNK)
    s.shutdown(socket.SHUT_WR)
    assert int.from_bytes(s.recv(8), 'big') == sent
    s.close()


def mbit(what, port, ways, total, pids=()):
    before = [cost(p)[2] for p in pids]
    threads = [threading.Thread(target=what, args=(port, total // ways)) for _ in range(ways)]
    t = time.time()
    for x in threads:
        x.start()
    for x in threads:
        x.join()
    took = time.time() - t
    used = [(cost(p)[2] - b) / took * 100 for p, b in zip(pids, before)]
    return total * 8 / took / 1e6, used


def first_byte(port):
    times = []
    for _ in range(40):
        t = time.perf_counter()
        s = open_(port)
        s.sendall(b'S')
        assert s.recv(1) == b'x'
        times.append((time.perf_counter() - t) * 1000)
        s.close()
        time.sleep(0.05)
    return statistics.median(times)


lib.EXE = build_loop()
sport = site()
server = OwnServer('srv-speed')
k = lib.Knet('speed')
try:
    port = lib.free_port()
    k.put('settings', {'proxy_port': port, 'mode': 'apps', 'check_address': False})
    k.post('servers/pair', {'code': server.code, 'name': 'Test box'})
    k.post('connect', {})
    lib.check(k.until('on'), 'on', k.state()['why'])
    pids = (k.proc.pid, server.proc.pid)
    for name, what in (('down', down), ('up', up)):
        for ways in (1, 8):
            plain, _ = mbit(what, 0, ways, TOTAL)
            through, used = mbit(what, port, ways, TOTAL, pids)
            print(f'{name} {ways}: without knet {plain:.0f} Mbit/s, through {through:.0f} Mbit/s; processor knet {used[0]:.0f}%, server {used[1]:.0f}% of one')
            lib.check(through > 300, f'{name} {ways} is carried', f'{through:.0f}')
    plain, through = first_byte(0), first_byte(port)
    print(f'first byte of a small page: without {plain:.2f} ms, through {through:.2f} ms')

    print('-- the real internet, the program\'s own speed test (practice server, same home line both ways)')
    k.put('settings', {'server': 'laptop'})
    lib.check(k.until('on', 20), 'on the practice server', k.state()['why'])
    job = k.post('tools/speed', {})['job']
    r = lib.wait(lambda: (j := k.get(f'jobs/{job}'))['state'] != 'running' and j, 70, 0.5)
    lib.check(r and r['state'] == 'done', 'speed test finishes', str(r and r['says']))
    if r and r['result']:
        print('   through', r['result']['through'], 'without', r['result']['without'])
    for label, args in (('without', []), ('through', ['--socks5-hostname', f'127.0.0.1:{port}'])):
        t = [float(curl(*args, '-o', os.devnull, '-w', '%{time_starttransfer}', 'https://example.com/')[1] or 0) for _ in range(9)]
        print(f'   example.com first byte {label} knet: {statistics.median(t) * 1000:.0f} ms (median of 9)')
finally:
    k.stop()
    server.stop()
lib.done()
