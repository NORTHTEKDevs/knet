# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The switch: 30 times on and off with the practice server, changes while
connecting, a server that dies and comes back, a wrong certificate, a refused
token, a taken proxy port."""
import os
import socket
import time

import lib

lib.reg_clear()
# what the user had before, so that "put back" has something to get wrong
BEFORE = {'ProxyEnable': 1, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
lib.reg_set('Internet', BEFORE)


def clean(k, proxy, practice_port, what):
    """Everything the switch did is gone."""
    left = lib.wait(lambda: not lib.children(k.proc.pid), 8) and True
    closed = lib.wait(lambda: not lib.listening(proxy) and (not practice_port or not lib.listening(practice_port)), 8)
    state = k.state()
    bad = []
    if not left:
        bad.append(f'children {lib.children(k.proc.pid)}')
    if not closed:
        bad.append('a port still listens')
    if lib.reg('Internet') != BEFORE:
        bad.append(f'proxy {lib.reg("Internet")}')
    if lib.reg('RunOnce'):
        bad.append(f'RunOnce {lib.reg("RunOnce")}')
    if (k.dir / 'proxy.saved').exists():
        bad.append('proxy.saved')
    if state['status'] != 'off' or state['proxy']['listening'] or state['since'] != 0:
        bad.append(f'state {state["status"]} {state["proxy"]}')
    if bad:
        lib.check(False, what, '; '.join(bad))
    return not bad


def practice_port(k):
    return [s for s in k.get('servers') if s['id'] == 'laptop'][0]['port']


def says(k, kind='bad'):
    return [e['text'] for e in k.get('events?after=0') if e['kind'] in ('bad', 'warning')]


k = lib.Knet('switch')
proxy = lib.free_port()
servers = []
try:
    k.put('settings', {'check_address': False, 'proxy_port': proxy, 'mode': 'browsers'})
    started = time.time()
    good = 0
    for i in range(30):
        k.post('connect', {})
        st = k.until('on')
        if not st:
            lib.check(False, f'round {i}: on', str(k.state()))
            break
        if i % 10 == 0:
            now = lib.reg('Internet')
            lib.check(now['ProxyServer'] == f'127.0.0.1:{proxy}' and lib.listening(proxy) and '192.168.*' in now['ProxyOverride'], f'round {i}: on, the proxy setting points at knet', str(now))
            lib.check(sorted(n for _, n in lib.children(k.proc.pid)) == ['knet.exe', 'knet.exe'] and 'restore' in lib.reg('RunOnce').get('knet-restore', ''), f'round {i}: server, watcher and RunOnce are there', f'{lib.children(k.proc.pid)} {lib.reg("RunOnce")}')
        port = practice_port(k)
        k.post('disconnect')
        good += clean(k, proxy, port, f'round {i}: off leaves nothing behind')
    lib.check(good == 30, f'30 times on and off, clean after each ({time.time() - started:.0f} s)', str(good))

    # off at every moment of connecting
    good = 0
    for i, pause in enumerate((0, 0.02, 0.05, 0.1, 0.15, 0.2, 0.3, 0.4, 0.6, 0.9)):
        k.post('connect', {})
        time.sleep(pause)
        s = k.post('disconnect')
        at_once = s['status'] == 'off'
        time.sleep(0.4)
        good += at_once and clean(k, proxy, 0, f'off after {pause} s') and k.state()['status'] == 'off'
    lib.check(good == 10, 'off while connecting takes effect at once', str(good))
    for i in range(20):
        k.call('POST', 'connect', {})
        k.call('POST', 'disconnect')
    time.sleep(2)
    lib.check(clean(k, proxy, 0, 'after 20 quick toggles'), '20 toggles as fast as they can be sent')

    # --- change of mode and server while connecting ---------------------------
    outside = lib.Server('srv-switch')
    servers.append(outside)
    other = k.post('servers/pair', {'code': outside.code, 'name': 'Outside'})
    k.post('connect', {})
    k.post('connect', {'mode': 'apps'})
    k.post('connect', {'server': other['id']})
    k.post('connect', {'mode': 'browsers'})
    k.post('connect', {'server': 'laptop'})
    k.post('connect', {'server': other['id'], 'mode': 'apps'})
    st = k.until('on')
    time.sleep(1)
    st = k.state()
    lib.check(st['status'] == 'on' and st['mode'] == 'apps' and st['server']['id'] == other['id'], 'the last of six quick changes wins', str(st))
    lib.check(lib.reg('Internet') == BEFORE and lib.only_watcher(k) and lib.listening(proxy), 'apps mode: proxy listens, Windows untouched, no server of our own', f'{lib.reg("Internet")} {lib.children(k.proc.pid)}')
    k.put('settings', {'mode': 'browsers'})
    lib.check(lib.wait(lambda: lib.reg('Internet').get('ProxyServer') == f'127.0.0.1:{proxy}', 10), 'a mode change from settings connects again in the new mode')
    newport = lib.free_port()
    k.put('settings', {'proxy_port': newport})
    lib.check(lib.wait(lambda: lib.listening(newport) and not lib.listening(proxy) and lib.reg('Internet').get('ProxyServer') == f'127.0.0.1:{newport}', 10), 'a new port while connected moves the proxy and the setting', str(lib.reg('Internet')))
    proxy = newport
    lib.check(k.state()['status'] == 'on', 'and stays on')

    # --- the server dies and comes back ---------------------------------------
    outside.stop()
    started = time.time()
    st = k.until('problem', 20)
    took = time.time() - started
    lib.check(st and lib.within(took, 15), f'a killed server is noticed ({took:.1f} s)', str(k.state()))
    lib.check(st and st['why'] and st['proxy']['listening'] and st['latency_ms'] is None, 'with a sentence, the proxy stays', str(st))
    lib.check('The tunnel was lost.' in says(k), 'and an event', str(says(k)))
    lib.check(lib.reg('Internet').get('ProxyServer') == f'127.0.0.1:{proxy}', 'the browsers stay pointed at knet: nothing goes direct')
    time.sleep(8)
    lib.check(k.state()['status'] == 'problem', 'still problem while the server is away')
    outside.start()
    started = time.time()
    st = k.until('on', 40)
    took = time.time() - started
    lib.check(st and lib.within(took, 32), f'back on by itself after the server returns ({took:.1f} s)', str(k.state()))

    # --- the practice server dies ----------------------------------------------
    k.post('connect', {'server': 'laptop'})
    k.until('on')
    port = practice_port(k)
    victim = lib.command_child(k.proc.pid, ' server ')
    os.kill(victim, 9)
    started = time.time()
    st = lib.wait(lambda: (s := k.state())['status'] == 'on' and lib.listening(port) and lib.command_child(k.proc.pid, ' server ') not in (None, victim) and s, 20)
    lib.check(st, f'a killed practice server is started again ({time.time() - started:.1f} s)', str(k.state()))
    k.post('disconnect')
    clean(k, proxy, port, 'off after that')

    # --- wrong certificate, refused token --------------------------------------
    for what, wipe, word in (('certificate', ('cert.pem', 'key.pem'), 'certificate'), ('token', ('token',), '')):
        outside.stop()
        for f in wipe:
            (outside.folder / f).unlink()
        lib.setup_code(outside.folder, outside.port)
        outside.start()
        k.post('connect', {'server': other['id']})
        st = k.until('problem', 30)
        lib.check(st and st['why'], f'wrong {what}: problem with a sentence: {st and st["why"]}', str(k.state()))
        time.sleep(4)
        st = k.state()
        lib.check(st['status'] == 'problem' and not st['proxy']['listening'] and lib.reg('Internet') == BEFORE and lib.only_watcher(k), f'wrong {what}: nothing was in place, so nothing is held', f'{st["proxy"]} {lib.reg("Internet")} {lib.children(k.proc.pid)}')
        lib.check(st['retrying'], f'wrong {what}: tried again, it may pass', str(st))
        count = [e['text'] for e in k.get('events?after=0')].count(st['why'])
        time.sleep(3)
        lib.check([e['text'] for e in k.get('events?after=0')].count(st['why']) == count, f'wrong {what}: said once')
        s, v = k.call('POST', 'servers/test', {'id': other['id']})
        lib.check(s == 200 and not v['ok'] and v['says'], f'wrong {what}: the test says so: {v.get("says")}', str(v))
        s, v = k.call('POST', 'servers/pair', {'code': outside.code})
        lib.check(s == 400 and v['error'], f'wrong {what}: pairing with the old code is refused', str(v))
        k.post('disconnect')
        # the server of this copy still shuts out after wrong codes
        outside.stop()
        outside.code = lib.setup_code(outside.folder, outside.port)
        outside.start()
        k.post('servers/pair', {'code': outside.code})
        k.post('connect', {})
        lib.check(k.until('on'), f'paired again after the wrong {what}: on', str(k.state()))
        k.post('disconnect')

    # --- the port is taken ------------------------------------------------------
    lib.wait(lambda: not lib.listening(proxy), 5)
    with socket.socket() as taken:
        taken.bind(('127.0.0.1', proxy))
        taken.listen()
        k.post('connect', {'server': 'laptop'})
        st = k.until('on', 20)
        got = k.get('settings')['proxy_port']
        lib.check(bool(st) and proxy < got <= proxy + 20 and lib.listening(got), f'a taken port: knet takes the next free one, {got}', str(k.state()))
        said = [e['text'] for e in k.get('events') if str(proxy) in e['text'] and str(got) in e['text']]
        lib.check(len(said) == 1 and 'another program' in said[0], 'and What happened names both ports', str(said))
        free = lib.free_port()
        k.put('settings', {'proxy_port': free})
        lib.check(k.until('on') and lib.wait(lambda: lib.listening(free) and not lib.listening(got), 10), 'choosing another port while on moves there', str(k.state()))
        proxy = free
    k.post('disconnect')
    clean(k, proxy, 0, 'off at the end')

    # --- a server that says nothing ---------------------------------------------
    outside.stop()
    with socket.socket() as mute:
        mute.bind(('127.0.0.1', outside.port))
        mute.listen(50)
        k.post('connect', {'server': other['id']})
        time.sleep(1.5)
        lib.check(k.state()['status'] == 'connecting', 'connecting to a silent server', str(k.state()))
        started = time.time()
        k.post('disconnect')
        lib.check(k.state()['status'] == 'off' and lib.within(time.time() - started, 1), 'off at once while it waits')
        k.post('connect', {'server': 'laptop'})
        started = time.time()
        lib.check(k.until('on', 15), f'and another server connects right after ({time.time() - started:.1f} s)', str(k.state()))
        k.post('disconnect')

    # --- quit while on -------------------------------------------------------------
    k.post('connect', {})
    k.until('on')
    kids = lib.children(k.proc.pid)
    lib.check(k.stop() == 0, 'quit while on ends with 0', str(k.proc.returncode))
    lib.check(lib.wait(lambda: not any(lib.alive(p) for p, _ in kids), 5) and lib.reg('Internet') == BEFORE and not lib.reg('RunOnce') and not (k.dir / 'run.json').exists(),
              'quit puts everything back and ends its children', f'{lib.reg("Internet")} {lib.reg("RunOnce")}')
finally:
    k.stop()
    for s in servers:
        s.stop()
    lib.reg_clear()
lib.done()
