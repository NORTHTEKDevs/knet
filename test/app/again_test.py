# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Faults the switch once had: each of them stays repaired.
Names of cases as arguments run only those."""
import ctypes
import http.client
import socket
import sys
import threading
import time
from ctypes import wintypes

import lib

BEFORE = {'ProxyEnable': 1, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
PORT = lib.free_port()


def ours():
    r = lib.reg('Internet')
    return r.get('ProxyEnable') == 1 and r.get('ProxyServer') == f'127.0.0.1:{PORT}'


def start(name, mode, helper=None, settings=None, **kw):
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    k = lib.Knet('switch-' + name, env={'KNET_HELPER': helper or lib.fake_helper()}, **kw)
    k.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': mode, 'try_first': False, **(settings or {})})
    return k


def until(k, what, seconds=20):
    return lib.wait(lambda: what(k.state()), seconds)


def on(k, **body):
    k.post('connect', body)
    return until(k, lambda s: s['status'] == 'on')


def brief(k):
    s = k.state()
    return {'status': s['status'], 'mode': s['mode'], 'why': s['why'], 'wanted': s['wanted'],
            'holding': s['protection']['holding'], 'leftover': s['protection']['leftover']}


# 1. let go (no kill switch), then mode browsers, then the kill switch on
def letgo_then_browsers(srv):
    k = start('letgo', 'everything', settings={'kill_switch': False})
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid), brief(k)
        srv.stop()
        assert lib.wait(lambda: not lib.carried(k), 40), 'R4 did not let go'
        k.post('connect', {'mode': 'browsers'})
        until(k, lambda s: s['status'] == 'problem')
        lib.check(not lib.carried(k), 'mode browsers, server away: the whole PC is not carried')
        n = len(lib.heard(k, 'up'))
        k.put('settings', {'kill_switch': True})
        time.sleep(4)
        lib.check(len(lib.heard(k, 'up')) == n and not lib.carried(k),
                  'kill switch turned on in mode browsers: the helper is not told "up"', [lib.heard(k, 'up')[-1:], brief(k)])
    finally:
        k.stop()
        srv.start()


# 2. knet was ended while carrying the PC; the server cannot be reached
def leftover_server_away(srv):
    k = start('left1', 'everything')
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        k.put('settings', {'server': sid})
    finally:
        k.stop()
    (k.dir / 'leftover').write_text('1')
    srv.stop()
    k = lib.Knet('switch-left1', env={'KNET_HELPER': lib.fake_helper()}, fresh=False)
    try:
        lib.check(brief(k)['leftover'], 'at start: leftover', brief(k))
        k.post('connect', {})
        until(k, lambda s: s['status'] == 'problem')
        time.sleep(3)
        st = brief(k)
        # nothing was told "up" or "down": the old block is still there
        lib.check((k.dir / 'leftover').exists() and not lib.heard(k, 'down') and not lib.heard(k, 'up'), 'the old block is still in place', lib.helper_log(k))
        # leftover itself is hidden while mode everything is wanted (docs/architecture.md, the local API)
        lib.check(st['status'] == 'blocked' and st['holding'], 'and knet still says that the internet is blocked', st)
        k.post('disconnect')
        time.sleep(3)
        lib.check(not (k.dir / 'leftover').exists() or brief(k)['leftover'], 'Off: the block is lifted, or knet still says it is there', [brief(k), lib.heard(k, '')])
        k.post('restore')
        lib.check(lib.wait(lambda: not (k.dir / 'leftover').exists(), 8), '"Restore my connection" lifts it', [brief(k), lib.heard(k, '')])
    finally:
        k.stop()
        srv.start()


# 3. leftover, another mode, the server comes a moment later
def leftover_on_retry(srv):
    k = start('left2', 'browsers')
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        k.put('settings', {'server': sid})
    finally:
        k.stop()
    (k.dir / 'leftover').write_text('1')
    srv.stop()
    k = lib.Knet('switch-left2', env={'KNET_HELPER': lib.fake_helper()}, fresh=False)
    try:
        k.post('connect', {})
        until(k, lambda s: s['status'] == 'problem')
        srv.start()
        k.post('connect', {}) if False else None
        lib.check(until(k, lambda s: s['status'] == 'on', 40), 'on by retry', brief(k))
        time.sleep(3)
        lib.check(not brief(k)['leftover'], 'on: the block of the ended knet is gone', brief(k))
    finally:
        k.stop()
        srv.start()


# 4. Windows asks to end the session and the sign-out is then cancelled
def cancelled_sign_out(srv):
    k = start('signout', 'browsers')
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid) and ours(), brief(k)
        u = ctypes.WinDLL('user32')
        u.FindWindowExW.restype = wintypes.HWND
        u.FindWindowExW.argtypes = [wintypes.HWND, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR]
        u.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        h, mine = None, None
        while True:
            h = u.FindWindowExW(None, h, 'kryos-msgwin', None)
            if not h:
                break
            pid = wintypes.DWORD()
            u.GetWindowThreadProcessId(h, ctypes.byref(pid))
            if pid.value == k.proc.pid:
                mine = h
        assert mine, 'no message window'
        u.SendMessageW(mine, 0x11, 0, 0)   # WM_QUERYENDSESSION
        u.SendMessageW(mine, 0x16, 0, 0)   # WM_ENDSESSION, FALSE: it does not end
        time.sleep(4)
        lib.check(k.proc.poll() is None, 'knet still runs')
        lib.check(ours() and k.state()['wanted'], 'the sign-out was cancelled: knet is still on', [brief(k), lib.reg('Internet')])
    finally:
        k.stop()


# 5. somebody else makes Windows go around knet without touching ProxyServer
def other_ways_around(srv):
    k = start('pac', 'browsers')
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid) and ours(), brief(k)
        lib.reg_set('Internet', {'AutoConfigURL': 'http://wpad.example.test/proxy.pac'})
        time.sleep(5)
        st = brief(k)
        lib.check(st['status'] != 'on' and not st['holding'], 'an automatic script (it wins over the proxy): knet notices', st)
        assert on(k), brief(k)
        lib.reg_set('Internet', {'ProxyOverride': '*'})
        time.sleep(5)
        st = brief(k)
        lib.check(st['status'] != 'on' and not st['holding'], 'exceptions "*" (everything goes around): knet notices', st)
    finally:
        k.stop()


# 6. the user says no to the Windows question while knet is on in mode browsers
def refused_switch(srv):
    # no stand-in at all: in a test knet then takes it as "the user said no"
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    was, lib.EXE = lib.EXE, lib.BUILD / 'loop' / 'knet.exe'   # 127.77/16 plays the internet
    srv = lib.Server('srv-switch-loop')
    k = lib.Knet('switch-refused', env={'KNET_HELPER': ''})
    web = socket.socket()
    web.bind(('127.77.0.1', 0))
    web.listen(16)

    def answer():
        while True:
            try:
                c, _ = web.accept()
            except OSError:
                return
            c.recv(4096)
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi')
            c.close()

    def through():
        try:
            c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=8)
            c.request('GET', f'http://127.77.0.1:{web.getsockname()[1]}/')
            return c.getresponse().read() == b'hi'
        except OSError:
            return False

    threading.Thread(target=answer, daemon=True).start()
    try:
        k.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': 'browsers'})
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid) and through(), brief(k)
        k.post('connect', {'mode': 'everything'})
        until(k, lambda s: s['status'] == 'problem')
        time.sleep(1)
        st, works = brief(k), through()
        lib.check(works or 'nothing changed' not in st['why'],
                  'the page does not say "nothing changed" while the browsers can no longer load anything', [st, ours(), works])
    finally:
        k.stop()
        web.close()
        srv.stop()
        lib.EXE = was


# 7. the helper says "down" did not work
def down_fails(srv):
    text = (lib.HERE / 'fake_helper.py').read_text()
    # the copy lies in another folder than the one it is made of
    own = 'os.path.dirname(os.path.dirname(os.path.abspath(__file__)))'
    assert own in text
    text = text.replace(own, repr(str(lib.HERE.parent)))
    text = text.replace("        send('state off The normal connection is back.')\n        send('done')",
                        "        if mode() == 'faildown':\n            send('done Some changes could not be undone; restart the PC to undo them.')\n        else:\n            send('state off The normal connection is back.')\n            send('done')")
    lib.BUILD.mkdir(exist_ok=True)
    (lib.BUILD / 'fake_faildown.py').write_text(text)
    bat = lib.BUILD / 'fake_faildown.bat'
    bat.write_text(f'@"{sys.executable}" -I "{lib.BUILD / "fake_faildown.py"}" %*\n')
    k = start('faildown', 'everything', helper=str(bat))
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid), brief(k)
        lib.tell(k, 'faildown')
        k.post('disconnect')
        time.sleep(3)
        texts = [e['text'] for e in k.get('events?after=0')]
        lib.check('knet is off. Your normal connection is back.' not in texts or k.state()['why'],
                  '"down" failed: knet does not just say the normal connection is back', [brief(k), texts[-3:]])
    finally:
        k.stop()


# 8. removing the server that is in use
def remove_in_use(srv):
    k = start('remove', 'browsers')
    try:
        sid = k.post('servers/pair', {'code': srv.code, 'name': 'a'})['id']
        assert on(k, server=sid) and ours(), brief(k)
        k.post('servers/remove', {'id': sid})
        time.sleep(3)
        lib.check(ours() or 'Click again to remove and turn knet off' in (lib.ROOT / 'src' / 'v_pages.kry').read_text('utf-8'),
                  'Remove of the server in use: protection stays, or the window says before that it turns knet off', brief(k))
    finally:
        k.stop()


CASES = [letgo_then_browsers, leftover_server_away, leftover_on_retry, cancelled_sign_out, other_ways_around, refused_switch, down_fails, remove_in_use]
server = lib.Server('srv-switch-red')
try:
    for case in CASES:
        if len(sys.argv) == 1 or case.__name__ in sys.argv[1:]:
            print('== ' + case.__name__, flush=True)
            try:
                case(server)
            except Exception as e:
                lib.check(False, case.__name__ + ' ran', repr(e))
            server.start()
finally:
    server.stop()
    lib.reg_clear()
lib.done()
