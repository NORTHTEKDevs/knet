# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""curl and a headless Edge of its own profile through the proxy, also to a few
real sites (reference server)."""
import os
import shutil
from lib import *

sp = free_port()
server = reference(sp)
k = Knet().setup(sp)
site = Site()
EDGE = next((p for p in [os.environ.get('KNET_EDGE') or ''] + [os.path.join(os.environ.get(v) or '', r'Microsoft\Edge\Application\msedge.exe') for v in ('ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA')] if os.path.isfile(p)), 'msedge.exe')
url = f'http://site.test:{site.port}/page'

def curl(*args):
    r = subprocess.run(['curl', '-sS', '--max-time', '20', *args], capture_output=True, creationflags=NOWIN)
    return r.returncode, r.stdout, r.stderr.decode(errors='replace')

ways = (('-x', f'http://127.0.0.1:{k.port}'), ('-p', '-x', f'http://127.0.0.1:{k.port}'),
        ('-x', f'socks5h://127.0.0.1:{k.port}'), ('-x', f'socks5://127.0.0.1:{k.port}'))
for way in ways:
    target = url if 'socks5://' not in way[-1] else f'http://127.77.0.10:{site.port}/page'
    rc, out, err = curl(*way, target)
    check(rc == 0 and b'through knet' in out, f'curl {" ".join(way[:-1])} {way[-1].split(":")[0]}: {rc} {err.strip()}')
(WORK / 'body.bin').write_bytes(pattern(5_000_000))
rc, out, err = curl('-x', f'http://127.0.0.1:{k.port}', '--data-binary', f'@{WORK / "body.bin"}', f'http://site.test:{site.port}/h')
check(out.decode() == hashlib.sha256(pattern(5_000_000)).hexdigest(), f'curl POST 5 MB (Expect: 100-continue): {rc} {err}')

def edge(proxy, target):
    profile = WORK / 'edge'
    shutil.rmtree(profile, ignore_errors=True)
    # --do-not-de-elevate: started by a program with administrator rights, Edge otherwise starts itself
    # again without them, and what it prints is lost with the first one
    p = subprocess.run([EDGE, '--headless=new', '--do-not-de-elevate', '--disable-gpu', '--no-first-run', '--disable-background-networking',
                        '--disable-sync', '--disable-features=msImplicitSignin', '--disable-component-update', f'--user-data-dir={profile}',
                        f'--proxy-server={proxy}', '--virtual-time-budget=3000', '--timeout=15000', '--dump-dom', target],
                       capture_output=True, timeout=40, creationflags=NOWIN)
    return p.stdout.decode(errors='replace')

for proxy in (f'127.0.0.1:{k.port}', f'socks5://127.0.0.1:{k.port}'):
    dom = edge(proxy, url)
    check('through knet' in dom, f'Edge through {proxy.split("127")[0] or "http"}: {dom[:80]!r}')

for target, want in (('http://example.com/', 'Example Domain'), ('https://example.com/', 'Example Domain'),
                     ('https://www.cloudflare.com/cdn-cgi/trace', 'h=www.cloudflare.com')):
    rc, out, err = curl('-A', 'client', '-x', f'http://127.0.0.1:{k.port}', target)
    check(want.encode() in out, f'real site {target}: {rc} {err.strip()}')
    rc, out, err = curl('-A', 'client', '-x', f'socks5h://127.0.0.1:{k.port}', target)
    check(want.encode() in out, f'real site by SOCKS {target}: {rc} {err.strip()}')
dom = edge(f'127.0.0.1:{k.port}', 'https://example.com/')
check('Example Domain' in dom, f'Edge, a real https site: {dom[:80]!r}')

# the same site sent directly by a rule
k.cmd('rule', 2, 'example.com', 2)
before = sum(1 for l in server.lines if 'example.com' in l)
rc, out, err = curl('-A', 'client', '-x', f'http://127.0.0.1:{k.port}', 'https://example.com/')
settle(k)
r = next(x for x in k.rows(True) if x['program'] == 'curl.exe')
check(b'Example Domain' in out and r['via'] == 'direct' and sum(1 for l in server.lines if 'example.com' in l) == before,
      f'real site direct: {r["via"]}')

# what Edge left open ends 60 seconds after its end of the connection went
for x in k.rows():
    print('  still open:', x['program'], x['host'], x['state'])
check(settle(k, 70) == 0, f'open count 0 {k.open_count()}')
check(k.alive(), 'alive')
done()
