# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What the tests of link.kry share: the driver, the fake helper."""
import os, socket, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
tmp = os.path.join(here, 'tmp')
os.makedirs(tmp, exist_ok=True)
NO_WINDOW = 0x08000000
failed = []

def check(ok, what, got=''):
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok else f'  got: {got!r}'), flush=True)
    if not ok:
        failed.append(what)

def done():
    print('ALL PASSED' if not failed else f'{len(failed)} FAILED')
    sys.exit(1 if failed else 0)

def mode(m):
    open(os.path.join(tmp, 'mode.txt'), 'w').write(m)

def helper_log():
    try:
        return open(os.path.join(tmp, 'helper.log'), encoding='utf-8').read()
    except FileNotFoundError:
        return ''

def bat():
    p = os.path.join(tmp, 'helper.bat')
    open(p, 'w').write(f'@"{sys.executable}" -I "{os.path.join(here, "fake_helper.py")}" %*\n')
    return p

class Driver:
    def __init__(self, exe='linktest.exe', extra=()):
        l = socket.socket()
        l.bind(('127.0.0.1', 0))
        l.listen(1)
        self.p = subprocess.Popen([os.path.join(here, exe), str(l.getsockname()[1]), *extra], creationflags=NO_WINDOW)
        l.settimeout(10)
        self.s, _ = l.accept()
        l.close()
        self.f = self.s.makefile('rb')

    def __call__(self, line, limit=70):
        self.s.settimeout(limit)
        self.s.sendall(line.encode() + b'\n')
        r = self.f.readline()
        if not r:
            raise RuntimeError(f'the driver ended ({self.p.wait(5)}) at: {line}')
        return r[:-1].decode('utf-8', 'replace')

    def wait_state(self, want, limit=10):
        t = time.time()
        while True:
            r = self('state')
            if r.startswith(want) or time.time() - t > limit:
                return r
            time.sleep(0.05)

    def alive(self):
        return self.p.poll() is None

    def close(self):
        self.s.close()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()

def secret_from_log():
    w = [l for l in helper_log().splitlines() if l.startswith('started')][-1].split()
    return int(w[1]), bytes.fromhex(w[2])
