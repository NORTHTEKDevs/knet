# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A firewall or a security program on this PC keeps knet offline (here the file "barred"
says so, see core_barred): no server is blamed, no other one is tried, and once knet is
let through it connects by itself."""
import time

import lib

# in this build 127.77.x plays the internet
lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
import world

WHY = 'A firewall or security program on this PC keeps knet offline. Allow knet there, and it goes on by itself.'


def says(k):
    s = k.state()
    return s['status'], s['why']


def starts(k):
    return [r['server'] for r in world.tunnels(k, 'start')]


def barred(k):
    """From now on nothing of knet's leaves this PC, and no server answers it."""
    (k.dir / 'barred').write_text('')
    world.behave(k, all='dead')
    world.mute.update(ip for ip, *_ in world.RISEUP)


def allowed(k):
    world.mute.clear()
    world.behave(k)
    (k.dir / 'barred').unlink()


lib.shutil.rmtree(lib.BUILD / 'barred', ignore_errors=True)
world.lists(lib.BUILD / 'barred' / 'free', world.RISEUP)
k = lib.Knet('barred', env={'KNET_TUNNEL': world.TUNNEL, 'KNET_HELPER': lib.fake_helper()}, fresh=False, server=None)
try:
    k.put('settings', {'check_address': False, 'proxy_port': lib.free_port(), 'mode': 'apps'})
    barred(k)
    t = time.time()
    k.post('connect', {'mode': 'apps'})
    st = lib.wait(lambda: (s := k.state())['why'] == WHY and s['status'] == 'problem' and s['retrying'] and s, 10)
    took = time.time() - t
    lib.check(st and lib.within(took, 4), f'kept offline from the start: said after {took:.1f} s', says(k))
    said = lib.texts(k)
    lib.check(WHY in said and not any('did not answer' in x or 'No free server' in x for x in said), 'no server is blamed', said)
    # the stand-in needs a moment until it writes that it started
    lib.wait(lambda: starts(k), 10)
    n = len(starts(k))
    time.sleep(7)
    lib.check(k.state()['why'] == WHY and len(starts(k)) == n <= 1, 'it waits, and tries no other server meanwhile', starts(k))
    allowed(k)
    t = time.time()
    st = k.until('on', 12)
    lib.check(st and lib.within(time.time() - t, 7), f'let through: on by itself after {time.time() - t:.1f} s', says(k))
    # while it is on, somebody bars it
    n = len(starts(k))
    barred(k)
    lib.check(lib.wait(lambda: k.state()['why'] == WHY, 40), 'barred while on: said', says(k))
    lib.check(not any('did not answer' in x for x in lib.texts(k)), 'and again no server is blamed', lib.texts(k))
    allowed(k)
    lib.check(k.until('on', 20), 'and on again by itself', says(k))
finally:
    world.mute.clear()
    k.stop()
    lib.reg_clear()
lib.done()
