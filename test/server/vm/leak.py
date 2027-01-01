# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Memory after rounds of one kind of connection each, to see what grows without end."""
import collections, sys
argv = sys.argv[1:]
sys.argv = ['cli', argv[0], 'none']
exec(open('/root/t/cli.py').read().split("{'basic'")[0])
# the kind is the last digit of the number handed to one()
KINDS = {'udp': 1, 'dns': 2, 'refused': 3, 'tcp-name': 4, 'tcp': 5}


def plain(i):
    s = tcp_to((srv.ip, srv.port), timeout=20)
    s.close()


def tls(i):
    with srv.tls(timeout=20):
        pass


def signin(i):
    with srv.signin(timeout=20):
        pass


def maps():
    c, name = collections.Counter(), ''
    for x in open('/proc/%d/smaps' % main_pid()):
        f = x.split()
        if not f[0].endswith(':'):
            lo, hi = (int(v, 16) for v in f[0].split('-'))
            name = f[5] if len(f) > 5 else 'anon %d' % ((hi - lo) // 1024)
        elif f[0] == 'Rss:':
            c['anon' if name.startswith('anon') else name] += int(f[1])
            c['mappings'] += 1
    return c


rounds, n = int(argv[1]), int(argv[2])
for name in argv[3:]:
    do = {'plain': plain, 'tls': tls, 'signin': signin}.get(name) or (lambda i, k=KINDS.get(name, 0): one(i * 10 + k))
    out, m = [], []
    for r in range(rounds + 1):
        with concurrent.futures.ThreadPoolExecutor(int(__import__("os").environ.get("W", "4"))) as pool:
            list(pool.map(do, range(n)))
        time.sleep(1.5)
        do(0)
        time.sleep(1.5)
        out.append(used()[0])
        m.append(maps())
    print('%-9s resident KB after each %d: %s  %s' % (name, n, out, dict(m[-1] - m[0])), flush=True)
