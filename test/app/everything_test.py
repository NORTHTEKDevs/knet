# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Mode "everything" and spare addresses, with a stand-in for the helper: approve,
still asking, refused, failed, blocked, lost. Nothing is changed on Windows."""
import sys
import time

import lib

lib.reg_clear()
bat = lib.BUILD / 'fake_helper.bat'
bat.write_text(f'@"{sys.executable}" -I "{lib.HERE / "fake_helper.py"}" %*\n')


def mode(k, word):
    (k.dir / 'helper.mode').write_text(word)


def log(k):
    p = k.dir / 'helper.log'
    return p.read_text(encoding='utf-8') if p.exists() else ''


def heard(k, word):
    return [l for l in log(k).splitlines() if l.startswith('heard ' + word)]


def helpers(k):
    """The children, without the knet.exe that watches over this one while it is on."""
    return [c for c in lib.children(k.proc.pid) if c[1] != 'knet.exe']


server = lib.Server('srv-every')
k = lib.Knet('every', env={'KNET_HELPER': str(bat)})
try:
    # the trial minute has its own tests (protect_test.py)
    k.put('settings', {'check_address': False, 'proxy_port': lib.free_port(), 'try_first': False, 'mode': 'everything'})
    other = k.post('servers/pair', {'code': server.code})

    mode(k, 'refuse')
    k.post('connect', {'server': other['id']})
    st = k.until('problem', 30)
    # the stand-in ends without connecting: that is not "you said no" (only Windows can say that)
    lib.check(st and st['protection']['helper'] == 'off' and 'ended before it connected' in st['why'] and 'approve' not in st['why'], 'a helper that does not start: says so', str(k.state()))
    time.sleep(3)
    lib.check(log(k).count('started') == 1 and not helpers(k), 'and does not ask again by itself', log(k))

    mode(k, 'asking')
    k.post('connect', {})
    st = lib.wait(lambda: (s := k.state())['protection']['helper'] == 'asking' and s, 10)
    lib.check(st and st['status'] == 'connecting', 'asking: connecting, helper asking', str(k.state()))
    # long enough for the program to be in the middle of waiting for the helper
    time.sleep(0.6)
    started = time.time()
    s = k.post('disconnect')
    lib.check(s['status'] == 'off' and lib.within(time.time() - started, 1), 'off while Windows asks takes effect at once')
    mode(k, '')
    lib.check(lib.wait(lambda: not helpers(k) and k.state()['protection']['helper'] == 'off', 10), 'and the late helper goes away', f'{helpers(k)} {k.state()["protection"]}')

    mode(k, '')
    (k.dir / 'helper.log').unlink()
    k.post('connect', {})
    st = k.until('on')
    lib.check(st and st['protection'] == {'helper': 'on', 'kill_switch': True, 'blocking': False, 'holding': True, 'leftover': False, 'part': 'ready'} and not st['proxy']['listening'], 'approved: on, no local proxy', str(k.state()))
    up = heard(k, 'up')
    lib.check(len(up) == 1 and up[0] == f'heard up 127.0.0.1 {server.port} 1 1 1 0', 'the helper is told the server, port, kill switch, lan, quic', str(up))

    k.put('settings', {'kill_switch': False})
    lib.check(lib.wait(lambda: len(heard(k, 'up')) == 2 and heard(k, 'up')[1].endswith(' 0 1 1 0'), 5), 'kill switch off: the helper is told again, without reconnecting', str(heard(k, 'up')))
    lib.check(k.state()['status'] == 'on', 'still on')
    k.put('settings', {'kill_switch': True, 'block_quic': False})
    lib.check(lib.wait(lambda: heard(k, 'up')[-1].endswith(' 1 1 0 0'), 5), 'block QUIC off reaches it too', str(heard(k, 'up')))

    k.post('disconnect')
    lib.check(lib.wait(lambda: heard(k, 'down') and k.state()['protection']['helper'] == 'off', 8), 'off: the helper is told down', log(k))
    count = log(k).count('started')
    k.post('connect', {})
    lib.check(k.until('on') and log(k).count('started') == count, 'on again without a second question', log(k))

    mode(k, 'blocked')
    st = k.until('blocked')
    lib.check(st and st['protection']['blocking'] and st['why'] == 'The packet process stopped.', 'blocked, as the helper says', str(k.state()))
    time.sleep(4)
    lib.check(k.state()['status'] == 'blocked', 'stays blocked while the helper says so')
    texts = [e['text'] for e in k.get('events?after=0')]
    mode(k, '')
    lib.check(k.until('on', 35), 'and on again when it is up', str(k.state()))
    lib.check(texts.count('The tunnel was lost.') <= 2, 'without a flood of events', str(texts))

    server.stop()
    started = time.time()
    st = k.until('blocked', 20)
    lib.check(st and lib.within(time.time() - started, 15) and st['protection']['blocking'], f'server gone with the kill switch: blocked ({time.time() - started:.1f} s)', str(k.state()))
    server.start()
    lib.check(k.until('on', 40), 'back on when the server is back', str(k.state()))
    k.put('settings', {'kill_switch': False})
    server.stop()
    st = k.until('problem', 20)
    lib.check(st and not st['protection']['blocking'], 'server gone without the kill switch: problem', str(k.state()))
    server.start()
    k.put('settings', {'kill_switch': True})
    lib.check(k.until('on', 40), 'on again', str(k.state()))

    mode(k, 'die')
    st = k.until('problem', 10)
    lib.check(st and 'Windows part' in st['why'] and st['protection']['helper'] == 'off', 'the helper dies: problem with a sentence', str(k.state()))
    time.sleep(2)
    lib.check(not helpers(k), 'no child left', str(helpers(k)))

    mode(k, 'failup')
    k.post('connect', {})
    st = k.until('problem', 30)
    lib.check(st and 'adapter' in st['why'], f'the helper cannot set up: {st and st["why"]}', str(k.state()))
    k.post('disconnect')

    # --- spare addresses on this PC, for the practice server -----------------
    mode(k, '')
    k.post('connect', {'mode': 'apps', 'server': 'laptop'})
    k.until('on')
    k.put('settings', {'laptop_addresses': 4})
    lib.check(lib.wait(lambda: heard(k, 'addresses 4') and k.state()['address']['can_generate'] and k.state()['address']['prefix'] == '2001:db8:77:1::', 10), 'addresses are asked for while on', f'{k.state()["address"]} {log(k)}')
    k.put('settings', {'laptop_addresses': 0})
    lib.check(lib.wait(lambda: heard(k, 'addresses 0') and not k.state()['address']['can_generate'] and k.state()['address']['prefix'] == '', 10), 'and given back', str(k.state()['address']))
    # off takes them off the PC's network at once, not at its next change
    # (four were still on the Wi-Fi adapter 19 s after off, first real run)
    k.put('settings', {'laptop_addresses': 4})
    asked = lambda: heard(k, 'addresses')
    lib.check(lib.wait(lambda: asked()[-1] == 'heard addresses 4' and k.state()['address']['prefix'] != '', 10), 'spare addresses held again', str(asked()))
    four = asked().count('heard addresses 4')
    k.post('disconnect')
    lib.check(lib.wait(lambda: asked()[-1] == 'heard addresses 0', 5) and not heard(k, 'bye'), 'off: they are removed at once, the helper stays', log(k)[-200:])
    k.post('connect', {})
    lib.check(lib.wait(lambda: asked().count('heard addresses 4') == four + 1 and k.state()['address']['prefix'] != '', 15), 'on again: they are added again', str(asked()))
    k.put('settings', {'laptop_addresses': 0})
    lib.wait(lambda: asked()[-1] == 'heard addresses 0', 5)
    k.post('disconnect')
    k.put('settings', {'mode': 'everything', 'server': other['id']})
    k.post('connect', {})
    k.until('on')
    lib.check(k.stop() == 0, 'quit while everything goes through')
    lib.check(heard(k, 'down') and heard(k, 'bye') and log(k).rstrip().endswith('ended'), 'quit: down, then bye', log(k)[-300:])
finally:
    k.stop()
    server.stop()
    lib.reg_clear()
lib.done()
