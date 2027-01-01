# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Mode everything with "This PC" and spare addresses held: the packet process
and the practice server must treat names as they do with a rented server that
makes addresses. The stand-in helper says it holds ::1: it can be bound, but
nothing on the internet is reached from it, so IPv6 does not work and the site
must then be reached over IPv4. Uses the internet and a network with IPv6."""
import socket
import subprocess
import sys
import time

from common import *
sys.path.insert(0, str(ROOT / 'test' / 'link'))
from pump_side import parse, query   # noqa: E402

lib.reg_clear()
helper = lib.BUILD / 'helper.bat'
helper.write_text(f'@"{sys.executable}" -I "{HERE / "helper.py"}" %*\n')
pump = lib.BUILD / 'pump.cmd'
pump.write_text(f'@"{lib.EXE}" %*\n')
harness = None
k = lib.Knet('laptop', env={'KNET_HELPER': str(helper)})


def ask(line):
    harness.stdin.write(line + '\n')
    harness.stdin.flush()
    return harness.stdout.readline().strip()


def lookup(name, kind, qid):
    r = ask('dns ' + query(name, kind, qid).hex())
    return parse(bytes.fromhex(r)) if r not in ('', 'none') else None


def records(a, kind):
    return [d for t, d in a[4] if t == kind] if a else []


try:
    (k.dir / 'helper.addresses').write_text('::1')
    k.put('settings', {'mode': 'everything', 'choice': 'site', 'laptop_addresses': 3, 'try_first': False, 'check_address': False})
    k.post('connect', {})
    lib.check(k.until('on', 30), 'on', k.state()['why'])
    started = [l for l in (k.dir / 'helper.log').read_text().splitlines() if l.startswith('started')][-1].split()
    exe = HERE / 'harness' / 'target' / 'release' / 'linkharness.exe'
    harness = subprocess.Popen([str(exe), str(pump), started[-2], started[-1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=lib.FLAGS)
    lib.check(lib.wait(lambda: 'heard addresses 3' in (k.dir / 'helper.log').read_text(), 10), 'spare addresses are asked for')
    time.sleep(2)

    name = 'www.google.com'
    a4 = lookup(name, 1, 21)
    lib.check(a4 and a4[1] == 0 and not records(a4, 1), 'a name with both: the IPv4 answer is empty', str(a4))
    a6 = lookup(name, 28, 22)
    lib.check(records(a6, 28), 'and the IPv6 answer has addresses', str(a6))
    if records(a6, 28):
        v6 = socket.inet_ntop(socket.AF_INET6, records(a6, 28)[0])
        r = ask(f'get [{v6}]:80 {name}')
        lib.check(not r.startswith('HTTP/'), 'IPv6 from an address that leads nowhere fails', r)
    a4 = lookup(name, 1, 23)
    lib.check(records(a4, 1), 'soon after, the same name is answered with IPv4', str(a4))
    if records(a4, 1):
        r = ask(f'get {socket.inet_ntoa(records(a4, 1)[0])}:80 {name}')
        lib.check(r.startswith('HTTP/1.1 '), 'and the site is reached', r)
    rows = (lambda v: v['open'] + v['recent'])(k.get('connections'))
    said = [(c['state'], c['via'], c['says']) for c in rows if c['port'] == 80]
    lib.check(any(s[0] == 'failed' and s[2] == 'The site refused the connection or could not be reached. Try again later.' for s in said), 'the list says why the first try failed', str(said))
    harness.stdin.close()
    harness.wait(10)
    k.post('disconnect')
    lib.check(k.until('off'), 'off')
finally:
    if harness and harness.poll() is None:
        harness.stdin.close()
        try:
            harness.wait(5)
        except subprocess.TimeoutExpired:
            for pid, _ in lib.children(harness.pid):
                subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, creationflags=lib.FLAGS)
            harness.kill()
    k.stop()
    lib.reg_clear()
lib.done()
