# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What falls between the modules: off with connections open, the server gone
and back, sleep and wake, two windows, another port, 3,000 connections, and the
processor when nothing happens. A test site on 127.77.0.10 stands in for the web."""
import json
import socket
import struct
import threading
import time
from ctypes import wintypes

from common import *

SITE = '127.77.0.10'
open_at_site = []


def site():
    l = socket.socket()
    l.bind((SITE, 0))
    l.listen(512)

    def serve(c):
        open_at_site.append(c)
        try:
            while True:
                x = c.recv(65536)
                if not x:
                    break
                c.sendall(x)
        except OSError:
            pass
        open_at_site.remove(c)
        c.close()

    def accept():
        while True:
            c, _ = l.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return l.getsockname()[1]


def echo(s, word=b'hello'):
    s.sendall(word)
    s.settimeout(10)
    return s.recv(100) == word


def once(port):
    try:
        s = socks(port, SITE, sport)
    except (OSError, AssertionError):
        return False
    ok = echo(s)
    # reset, so the test itself leaves nothing in TIME_WAIT
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('HH', 1, 0))
    s.close()
    return ok


def ended(s, seconds=5):
    s.settimeout(seconds)
    try:
        return s.recv(100) == b''
    except ConnectionError:
        return True
    except TimeoutError:
        return False


def hidden_window(pid):
    u = ctypes.WinDLL('user32')
    found = []

    def one(hwnd, _):
        owner, name = wintypes.DWORD(), ctypes.create_unicode_buffer(64)
        u.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(owner))
        u.GetClassNameW(wintypes.HWND(hwnd), name, 64)
        if owner.value == pid and name.value == 'kryos-msgwin':
            found.append(hwnd)
        return True

    u.EnumWindows(ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)(one), 0)
    return found[0] if found else 0


lib.EXE = build_loop()
sport = site()
server = OwnServer('srv-between')
k = lib.Knet('between')
try:
    port = lib.free_port()
    k.put('settings', {'proxy_port': port, 'mode': 'apps', 'check_address': False})
    k.post('servers/pair', {'code': server.code, 'name': 'Test box'})
    k.post('connect', {})
    lib.check(k.until('on'), 'on', k.state()['why'])

    print('-- off while connections are open', flush=True)
    held = [socks(port, SITE, sport) for _ in range(20)]
    lib.check(all([echo(s) for s in held]), '20 connections open')
    time.sleep(1)
    before = cost(k.proc.pid)
    t = time.time()
    k.post('disconnect')
    gone = [ended(s) for s in held]
    lib.check(all(gone) and time.time() - t < 6, 'off: every program sees its connection end', f'{gone.count(True)} of 20 in {time.time() - t:.1f} s')
    lib.check(lib.wait(lambda: not open_at_site, 10), 'and the site does too', str(len(open_at_site)))
    lib.check(lib.wait(lambda: not k.get('connections')['open'] and k.state()['traffic']['open'] == 0, 10), 'nothing is listed as open', str(k.state()['traffic']))
    lib.check(not once(port) and not lib.listening(port), 'the proxy is closed')
    for s in held:
        s.close()

    print('-- on and off ten times with a connection open', flush=True)
    for _ in range(10):
        k.post('connect', {})
        k.until('on')
        s = socks(port, SITE, sport)
        echo(s)
        k.post('disconnect')
        ended(s)
        s.close()
    k.post('connect', {})
    lib.check(k.until('on') and once(port), 'still works after that', k.state()['why'])
    time.sleep(3)
    after = cost(k.proc.pid)
    print(f'   handles {before[1]} -> {after[1]}, memory {before[0]} -> {after[0]} KB')
    lib.check(after[1] < before[1] + 30, 'no handles pile up', f'{before} {after}')

    print('-- the server goes away and comes back', flush=True)
    held = socks(port, SITE, sport)
    echo(held)
    server.proc.kill()
    server.proc.wait(5)
    lost = time.time()
    lib.check(ended(held, 10), 'the open connection ends')
    st = k.until('problem', 20)
    lib.check(st and time.time() - lost < 15, 'noticed within 15 seconds', f'{time.time() - lost:.1f} s {k.state()["status"]}')
    lib.check(not once(port) and not open_at_site, 'nothing reaches the site meanwhile, not even directly')
    lib.check(st and 'keeps trying' in st['why'], 'says why', str(st and st['why']))
    server.start()
    back = time.time()
    lib.check(k.until('on', 35) and once(port), 'on again by itself', k.state()['why'])
    print(f'   noticed after {time.time() - lost:.1f} s of loss; back {time.time() - back:.1f} s after the server')

    print('-- wake from sleep', flush=True)
    server.proc.kill()
    server.proc.wait(5)
    k.until('problem', 20)
    # by now the next try of its own is many seconds away
    time.sleep(20)
    server.start()
    hwnd = hidden_window(k.proc.pid)
    lib.check(hwnd, 'the hidden window is there')
    t = time.time()
    ctypes.WinDLL('user32').PostMessageW(wintypes.HWND(hwnd), 0x218, 18, 0)
    lib.check(k.until('on', 5), 'told that the PC woke, it tries at once', f'{k.state()["status"]} after {time.time() - t:.1f} s')
    print(f'   on {time.time() - t:.1f} s after the wake message')
    lib.check(once(port), 'and works')

    print('-- started twice', flush=True)
    (k.dir / 'url.txt').unlink()
    second = subprocess.run([str(lib.EXE)], env=k.env, creationflags=lib.FLAGS, timeout=20)
    url = k.url()
    status, body = k.raw('POST', '/api/hello', json.dumps({'code': url.split('#c=')[1]}))
    lib.check(second.returncode == 0 and status == 200, 'a second start: the running one opens its window again', f'{second.returncode} {status}')
    first_key, k.key = k.key, body['key']
    a = k.state()['status']
    k.key = first_key
    lib.check(a == 'on' and k.state()['status'] == 'on', 'and one that was open before goes on')

    print('-- another port', flush=True)
    held = socks(port, SITE, sport)
    echo(held)
    other = lib.free_port()
    k.put('settings', {'proxy_port': other})
    lib.check(lib.wait(lambda: lib.listening(other) and not lib.listening(port), 10), 'the proxy moves')
    lib.check(once(other), 'the new port works')
    lib.check(echo(held), 'a connection that was open goes on')
    held.close()
    with socket.socket() as taken:
        taken.bind(('127.0.0.1', 0))
        taken.listen(1)
        code, said = k.call('PUT', 'settings', {'proxy_port': taken.getsockname()[1]})
        lib.check(code == 400 and 'used by another program' in str(said), 'a taken port is refused plainly', f'{code} {said}')
        lib.check(once(other), 'and the old one goes on')
    k.put('settings', {'proxy_port': port})
    lib.check(lib.wait(lambda: lib.listening(port), 10) and once(port), 'back on the first port', k.state()['why'])

    print('-- 3,000 connections through the whole program', flush=True)
    with lib.SoakLock():
        def run(n):
            bad = 0
            for _ in range(n):
                bad += not once(port)
            return bad

        def many(n):
            results = []
            threads = [threading.Thread(target=lambda: results.append(run(n // 8))) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            return sum(results) + (8 - len(results))

        bad = many(304)
        time.sleep(3)
        base = cost(k.proc.pid), cost(server.proc.pid)
        t = time.time()
        for _ in range(4):
            bad += many(672)
            c = cost(k.proc.pid)
            print(f'   knet: {c[0]} KB {c[1]} handles', flush=True)
        took = time.time() - t
        time.sleep(3)
        end = cost(k.proc.pid), cost(server.proc.pid)
    took = max(took, 0.001)
    lib.check(bad == 0, '3,000 connections, every one answered', f'{bad} failed')
    for name, b, e in (('knet', base[0], end[0]), ('server', base[1], end[1])):
        print(f'   {name}: after 300 {b[0]} KB {b[1]} handles, after 3000 {e[0]} KB {e[1]} handles')
        lib.check(e[0] < b[0] + 6000 and e[1] < b[1] + 30, f'{name}: memory and handles flat', f'{b} {e}')
    print(f'   {2688 / took:.0f} connections a second')

    print('-- nothing happening', flush=True)
    time.sleep(10)

    def idle(seconds, poll):
        one, two = cost(k.proc.pid)[2], cost(server.proc.pid)[2]
        for _ in range(seconds):
            if poll:
                k.state()
            time.sleep(1)
        return ((cost(k.proc.pid)[2] - one) / seconds * 100, (cost(server.proc.pid)[2] - two) / seconds * 100)

    quiet = idle(30, False)
    watched = idle(15, True)
    k.post('disconnect')
    time.sleep(3)
    off = idle(15, False)
    print(f'   percent of one processor: on {quiet[0]:.2f} (server {quiet[1]:.2f}), with a window asking {watched[0]:.2f}, off {off[0]:.2f}')
    lib.check(quiet[0] < 1.5 and off[0] < 1.0 and quiet[1] < 1.0, 'close to zero when idle', f'{quiet} {off}')
finally:
    k.stop()
    server.stop()
lib.done()
