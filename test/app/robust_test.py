# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A broken, an old and an empty config.json, 512 rules, two starts at once, and
many state polls: memory and handles stay flat."""
import ctypes
import json
import subprocess
import time
from ctypes import wintypes

import lib

lib.reg_clear()


def events(k):
    return [e['text'] for e in k.get('events?after=0')]


# --- broken, empty, not UTF-8 ------------------------------------------------
for what, content in (('broken', b'{\n"settings":{"mode":"apps"\n'), ('empty', b''), ('not UTF-8', b'\xff\xfe{}\x00\x81'),
                      ('other JSON', b'[1,2,3]'), ('huge', b'{\n' + b'x' * 3_000_000), ('cut off', b'{\n"settings":{"proxy_port":2000},\n"servers":[\n')):
    k = lib.Knet('conf', config=content)
    try:
        s = k.get('settings')
        lib.check(s['mode'] == 'browsers' and s['proxy_port'] == 1080 and s['server'] == 'free' and [x['id'] for x in k.get('servers')] == ['free', 'laptop'], f'{what} config.json: the defaults are used', str(s))
        lib.check(any('set aside' in t for t in events(k)) and (k.dir / 'config.broken.json').read_bytes() == content and not (k.dir / 'config.json').exists(), f'{what} config.json: set aside and said so', str(events(k)))
    finally:
        k.stop()

# --- an old one: fewer settings, ones that are gone, bad values ---------------
old = b'''{
"settings":{"mode":"apps","minutes":99999,"proxy_port":"x","lan":"block","gone_setting":5,"server":"nowhere"},
"servers":[
{"id":"s1","name":"Old server","host":"203.0.113.9","port":443}
],
"rules":[
{"kind":2,"match":"example.com","action":3},
{"kind":9,"match":"bad","action":3}
]
}
'''
k = lib.Knet('conf', config=old)
try:
    s = k.get('settings')
    lib.check(s['mode'] == 'apps' and s['lan'] == 'block' and s['minutes'] == 10 and s['proxy_port'] == 1080 and s['server'] == 'free', 'an old file: good values kept, bad ones default', str(s))
    servers = k.get('servers')
    lib.check([x['name'] for x in servers] == ['Free servers', 'Old server', 'This PC'] and servers[1]['latency_ms'] is None, 'its server is there', str(servers))
    lib.check([r['match'] for r in k.get('rules')['sites']] == ['example.com'] and not any('set aside' in t for t in events(k)), 'its rule is there and nothing is complained about')
    s2, v = k.call('POST', 'servers/test', {'id': 's1'})
    lib.check(s2 == 200 and not v['ok'] and 'pair it again' in v['says'], 'a server without a key says what to do', str(v))

    # --- all or nothing ---------------------------------------------------------
    before = k.get('settings')
    for bad in ({'minutes': 5, 'proxy_port': 80}, {'lan': 'direct', 'dns': 'x'}, {'kill_switch': False, 'minutes': 0}, {'choice': 'timer', 'server': 'nope'},
                {'keep_running': 1}, {'laptop_addresses': 65}, {'proxy_port': 2000.5}, {'mode': 'all'}):
        s2, v = k.call('PUT', 'settings', bad)
        if not (s2 == 400 and v['error'].endswith('.') and k.get('settings') == before):
            lib.check(False, f'all or nothing: {bad}', f'{s2} {v}')
    lib.check(k.get('settings') == before, 'a PUT with one bad value changes nothing')
    s2, v = k.call('PUT', 'settings', {'proxy_port': 80})
    print('     it says:', v['error'])

    # --- 512 rules survive a restart ---------------------------------------------
    for i in range(511):
        k.post('rules', {'kind': 'site', 'match': f'a{i}.{"long-label." * 4}example', 'action': 'block'})
    s2, v = k.call('POST', 'rules', {'kind': 'site', 'match': 'one-too-many.example', 'action': 'block'})
    lib.check(s2 == 400 and '512' in v['error'], 'rule 513 is refused with a sentence', str(v))
    k.put('settings', {'choice': 'timer', 'minutes': 42, 'dns': '2606:4700:4700::1111'})
finally:
    k.stop()
k = lib.Knet('conf', fresh=False)
try:
    r, s = k.get('rules'), k.get('settings')
    lib.check(len(r['sites']) == 512 and s['minutes'] == 42 and s['choice'] == 'timer' and s['dns'] == '2606:4700:4700::1111' and [x['name'] for x in k.get('servers')][1] == 'Old server',
              f'all there after a restart ({(k.dir / "config.json").stat().st_size} bytes)', f'{len(r["sites"])} {s}')

    # --- two starts at once -------------------------------------------------------
    k.stop()
finally:
    k.stop()

folder = lib.BUILD / 'two'
import shutil
shutil.rmtree(folder, ignore_errors=True)
folder.mkdir()
env = lib.with_env(KNET_TEST=str(folder))
for attempt in range(5):
    pair = [subprocess.Popen([str(lib.EXE)], env=env, creationflags=lib.FLAGS, stdout=subprocess.DEVNULL) for _ in range(2)]
    ended = lib.wait(lambda: [p for p in pair if p.poll() is not None], 15)
    time.sleep(1)
    still = [p for p in pair if p.poll() is None]
    ok = bool(ended) and len(still) == 1 and ended[0].returncode == 0
    if ok:
        k = object.__new__(lib.Knet)
        k.dir, k.proc, k.local, k.key = folder, still[0], __import__('threading').local(), ''
        k.sign_in()  # the newest code is in url.txt
        ok = k.state()['status'] == 'off' and k.stop() == 0
    for p in pair:
        if p.poll() is None:
            p.kill()
    if not lib.check(ok, f'two starts at once, round {attempt}: one runs, the other hands over and ends', str([p.poll() for p in pair])):
        break
    (folder / 'url.txt').unlink(missing_ok=True)


# --- memory and handles ------------------------------------------------------------
class Mem(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in ('peak', 'ws', 'a', 'b', 'c', 'd', 'pagefile', 'peak_page', 'private')]


def measure(pid):
    k32 = ctypes.WinDLL('kernel32')
    k32.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k32.OpenProcess(0x1000 | 0x10, False, pid))
    m = Mem()
    m.cb = ctypes.sizeof(m)
    ctypes.WinDLL('psapi').GetProcessMemoryInfo(h, ctypes.byref(m), m.cb)
    n = wintypes.DWORD()
    k32.GetProcessHandleCount(h, ctypes.byref(n))
    k32.CloseHandle(h)
    return m.private // 1024, n.value


k = lib.Knet('poll')
try:
    k.put('settings', {'check_address': False, 'proxy_port': lib.free_port(), 'mode': 'apps'})
    k.post('connect', {})
    lib.check(k.until('on'), 'on for the polling')

    def poll(rounds):
        for i in range(rounds):
            for path in ('state', 'connections', 'history', 'addresses'):
                k.get(path)
            if i % 3 == 0:
                for path in ('servers', 'rules', 'settings', 'events?after=0'):
                    k.get(path)
            time.sleep(0.015)

    poll(150)
    time.sleep(2)
    first = measure(k.proc.pid)
    started = time.time()
    rounds = 0
    while time.time() - started < 50:
        poll(100)
        rounds += 100
    time.sleep(2)
    last = measure(k.proc.pid)
    lib.check(rounds >= 600, f'{rounds} page rounds in {time.time() - started:.0f} s')
    lib.check(last[0] - first[0] < 3000 and last[1] - first[1] < 15, f'private memory {first[0]} -> {last[0]} KB, handles {first[1]} -> {last[1]}')
    lib.check(k.state()['status'] == 'on', 'still on')
finally:
    k.stop()
    lib.reg_clear()
lib.done()
