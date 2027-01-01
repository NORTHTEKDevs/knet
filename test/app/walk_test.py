# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""200 things the user and the network could do, in random order, and a checker
that knows rule R1: what protects goes away only when knet is turned off, when
the new mode's protection is there and the tunnel works, or (mode everything,
kill switch off) when the tunnel stayed down. `python walk_test.py [seed] [steps]`"""
import random
import sys
import threading
import time

import lib

SEED = int(sys.argv[1]) if len(sys.argv) > 1 else 5
STEPS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
BEFORE = {'ProxyEnable': 1, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
PORT = lib.free_port()


class Proxy:
    """Watches the Windows proxy all the time and counts each time it stops being knet's."""

    def __init__(self):
        self.lost, self.ours, self.on = 0, False, True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while self.on:
            r = lib.reg('Internet')
            now = r.get('ProxyEnable') == 1 and r.get('ProxyServer') == f'127.0.0.1:{PORT}'
            if self.ours and not now:
                self.lost += 1
            self.ours = now
            time.sleep(0.01)


rnd = random.Random(SEED)
print(f'seed {SEED}, {STEPS} steps', flush=True)
lib.reg_clear()
lib.reg_set('Internet', BEFORE)
servers = {n: lib.Server('srv-walk-' + n) for n in 'ab'}
k = lib.Knet('walk', env={'KNET_HELPER': lib.fake_helper()})
watch = None
bad, seen = [], {}
try:
    k.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': 'browsers'})
    k.call('PUT', 'settings', {'try_first': False})
    ids = {n: k.post('servers/pair', {'code': s.code, 'name': n})['id'] for n, s in servers.items()}
    ids['laptop'] = 'laptop'
    watch = Proxy()
    settings = k.get('settings')
    lost, downs, listening = 0, 0, False
    trail = []
    for step in range(STEPS):
        what = rnd.choices(['connect', 'off', 'mode', 'server', 'die', 'revive', 'kill', 'lan', 'quic', 'address', 'wait'],
                           [16, 7, 16, 14, 10, 14, 7, 4, 3, 3, 1])[0]
        off = False
        killed_off = not settings['kill_switch']
        if what == 'connect':
            k.post('connect', {})
        elif what == 'off':
            k.post('disconnect')
            off = True
        elif what in ('mode', 'server'):
            value = rnd.choice(['apps', 'browsers', 'everything'] if what == 'mode' else ['a', 'b', 'a', 'b', 'laptop'])
            body = {what: value if what == 'mode' else ids[value]}
            what += ' ' + value
            if rnd.random() < 0.5:
                k.post('connect', body)
            else:
                k.put('settings', body)
        elif what in ('die', 'revive'):
            name = rnd.choice('ab')
            servers[name].stop() if what == 'die' else servers[name].start()
            what += ' ' + name
        elif what in ('kill', 'lan', 'quic'):
            body = {'kill': {'kill_switch': not settings['kill_switch']}, 'lan': {'lan': rnd.choice(['block', 'direct'])},
                    'quic': {'block_quic': not settings['block_quic']}}[what]
            k.put('settings', body)
        elif what == 'address':
            k.post('address/new')
        else:
            time.sleep(11)
        settings = k.get('settings')
        killed_off = killed_off or not settings['kill_switch']
        lib.wait(lambda: k.state()['status'] != 'connecting', 20)
        time.sleep(rnd.choice([0.05, 0.2, 0.6]))
        trail = (trail + [what])[-8:]
        st = k.state()
        mode, on = st['mode'], st['status'] == 'on'
        link = lib.carried(k)
        now_downs = len(lib.heard(k, 'down'))
        now_listening = lib.listening(PORT)

        def complain(why):
            bad.append(f'step {step}: {why}; {st["status"]} {mode} kill={settings["kill_switch"]} "{st["why"]}" after {trail}')

        if watch.lost > lost and not (off or (on and mode != 'browsers')):
            complain('the Windows proxy was taken away')
        if now_downs > downs and not (off or (on and mode != 'everything') or (mode == 'everything' and killed_off)):
            complain('link_down')
        if listening and not now_listening and not (off or (on and mode == 'everything')):
            complain('the local proxy of mode apps was closed')
        if off and (lib.reg('Internet') != BEFORE or link):
            lib.wait(lambda: lib.reg('Internet') == BEFORE and not lib.carried(k), 8)
            if lib.reg('Internet') != BEFORE or lib.carried(k):
                complain('off did not give everything back')
        if st['status'] != 'off':
            held = k.state()['protection'].get('holding')
            if (link or watch.ours) and not held:
                complain('"holding" is false with something in place')
            if held and not (link or watch.ours or now_listening):
                complain('"holding" is true with nothing in place')
            if st['status'] == 'blocked' and not link:
                complain('"blocked" without a link')
        lost, downs = watch.lost, now_downs
        # P is protection in mode apps only, once it has worked there
        listening = now_listening and mode == 'apps' and st['status'] != 'off' and (on or listening)
        for key in (st['status'], 'link' if link else '', 'proxy' if watch.ours else '', 'R4' if 'normal connection' in st['why'] else ''):
            seen[key] = seen.get(key, 0) + 1
        if bad and len(bad) > 8:
            break
    k.post('disconnect')
    lib.check(lib.wait(lambda: lib.reg('Internet') == BEFORE and not lib.carried(k), 10), 'off at the end: all given back', lib.reg('Internet'))
    for line in bad:
        print('     ' + line)
    print('     seen:', {a: b for a, b in seen.items() if a})
    lib.check(not bad, f'{step + 1} random steps: protection was never missing while it was wanted', f'{len(bad)} complaints')
    lib.check(k.proc.poll() is None, 'knet is still running')
finally:
    if watch:
        watch.on = False
    k.stop()
    for s in servers.values():
        s.stop()
    lib.reg_clear()
lib.done()
