# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Which network the PC is on, which are known, and "turn on when the
network is new". The networks are faked with <folder>\\network; only the last
part reads the real one, read only, and never prints it."""
import json
import os
import pathlib
import time

import lib

lib.reg_clear()
BAT = lib.fake_helper()
check = lib.check
# tick, how long a new network must stay, how long one must be gone to be left
TIMES = '100 1000 3000'
STABLE, GONE = 1.0, 3.0

HOME = 'wifi0 wifi 02:00:00:00:00:01 Home Net'
CAFE = 'wifi0 wifi 02:00:00:00:00:02 Cafe Net'
BLIP = 'wifi0 wifi 02:00:00:00:00:03 Passing By'
DESK = 'eth0 cable 02:00:00:00:00:04'
DOCK = 'eth0 cable 02:00:00:00:00:05'


def start(name, auto=False, mode='apps', fresh=True, config=None, net=(), settings=None, times=TIMES):
    d = lib.BUILD / name
    if fresh:
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True, exist_ok=True)
    (d / 'network.times').write_text(times)
    (d / 'network').write_text('\n'.join(net))
    k = lib.Knet(name, env={'KNET_HELPER': BAT}, fresh=False, config=config)
    started.append(k)
    if fresh and config is None:
        base = {'server': 'laptop', 'check_address': False, 'proxy_port': lib.free_port(), 'mode': mode, 'try_first': False, 'auto_on': auto}
        base.update(settings or {})
        k.put('settings', base)
    return k


def net(k):
    return k.state().get('network')


def now_on(k, seconds=8):
    return lib.wait(lambda: k.state()['status'] == 'on', seconds)


def stays_off(k, seconds=STABLE * 3):
    until = time.time() + seconds
    while time.time() < until:
        st = k.state()
        if st['status'] != 'off' or st['wanted']:
            return False
        time.sleep(0.1)
    return True


def go(k, *lines):
    """Now on these networks, and long enough for knet to have seen it."""
    lib.network(k, *lines)
    time.sleep(0.4)


def settle():
    time.sleep(STABLE + 0.8)


def off(k):
    k.post('disconnect')
    lib.wait(lambda: not k.state()['proxy']['listening'] and not k.state()['protection']['holding'], 8)


def turned(k):
    return len([t for t in lib.texts(k) if 'turned itself on' in t])


started = []
try:
    # --- what the state says ---------------------------------------------------------
    k = start('network')
    check(net(k) == {'name': '', 'known': False, 'kind': 'none'}, 'no network', net(k))
    s, v = k.call('POST', 'network/known', {'known': True})
    check(s == 400 and v.get('error'), 'nothing to mark without a network', f'{s} {v}')
    go(k, HOME)
    check(net(k) == {'name': 'Home Net', 'known': False, 'kind': 'wifi'}, 'a Wi-Fi network', net(k))
    s, v = k.call('POST', 'network/known', {'known': 'yes'})
    check(s == 400, 'known is true or false', f'{s} {v}')
    s, v = k.call('POST', 'network/known', {'known': True})
    check(s == 200 and net(k)['known'] is True, 'marked as known', f'{s} {v} {net(k)}')
    go(k, DESK)
    check(net(k) == {'name': '', 'known': False, 'kind': 'cable'}, 'a cable, not known', net(k))
    go(k, HOME)
    check(net(k)['known'] is True, 'home again: known')
    k.post('network/known', {'known': False})
    check(net(k)['known'] is False, 'and forgotten')
    k.post('network/known', {'known': True})
    raw = (k.dir / 'config.json').read_text(encoding='utf-8')
    check('02:00' not in raw and '020000000001' not in raw and 'Home Net' not in raw and '"networks":"' in raw and '"net_salt":"' in raw, 'only a salted hash on disk', raw)
    other = start('network-b')
    go(other, HOME)
    other.post('network/known', {'known': True})
    a = json.loads('{' + raw.split('"networks":')[1].split('\n')[0].rstrip(',').join(['"n":', '}']))['n']
    b = (other.dir / 'config.json').read_text().split('"networks":"')[1].split('"')[0]
    check(len(a) == 32 and len(b) == 32 and a != b, 'the salt is its own on every PC', f'{a} {b}')
    other.stop()

    # --- turn on when the network is new ------------------------------------------------
    check(k.get('settings').get('auto_on') is False, 'off by default')
    go(k, CAFE)
    check(stays_off(k), 'with the setting off a new network changes nothing', k.state())
    k.put('settings', {'auto_on': True})
    check(net(k)['known'] is True, 'the network the PC is on when it is switched on counts as known', net(k))
    check(stays_off(k), 'and nothing turns on', k.state())

    go(k, HOME)
    check(stays_off(k), 'a known network: nothing', k.state())
    lib.network(k, BLIP)
    time.sleep(STABLE / 3)
    check(k.state()['status'] == 'off', 'not at once: the network has to stay', k.state())
    lib.network(k, HOME)
    check(stays_off(k), 'another Wi-Fi for a moment: nothing', k.state())

    before = turned(k)
    go(k, BLIP)
    check(now_on(k), 'joining a network that is not known turns knet on', k.state())
    check(turned(k) == before + 1 and net(k)['known'] is False, 'an event says so', lib.texts(k))
    off(k)
    check(stays_off(k), 'turned off by the user: it stays off on this network', k.state())
    go(k)
    time.sleep(GONE / 3)
    go(k, BLIP)
    check(stays_off(k), 'the Wi-Fi gone for a moment (waking up): not a new join', k.state())

    # two adapters
    go(k, DOCK, BLIP)
    check(now_on(k), 'a cable to a network that is not known is a join', k.state())
    off(k)
    for i in range(3):
        go(k, BLIP, DOCK)
        settle()
        go(k, DOCK, BLIP)
        settle()
    check(k.state()['status'] == 'off', 'the traffic moving between two adapters is not', k.state())
    go(k, BLIP)
    check(stays_off(k), 'the cable pulled out: the Wi-Fi was there all along', k.state())

    # asleep for longer than it takes to leave a network
    lib.network(k)
    time.sleep(0.15)
    lib.suspend(k.proc.pid)
    time.sleep(GONE + 2)
    lib.network(k, BLIP)
    lib.suspend(k.proc.pid, False)
    check(stays_off(k), 'asleep and back on the same network: not a new join', k.state())

    go(k)
    time.sleep(GONE + 1.5)
    go(k, BLIP)
    check(now_on(k), 'left while awake and joined again: the next join', k.state())
    off(k)

    # the user acts while the new network is still being looked at
    k.post('network/known', {'known': False})
    go(k, CAFE)
    k.post('network/known', {'known': False})
    check(net(k)['known'] is False, 'the cafe is not known', net(k))
    k.post('connect', {})
    k.post('disconnect')
    check(stays_off(k), '"off" clicked just after joining wins', k.state())

    # during a pause the user wants the normal connection
    go(k, HOME)
    k.post('connect', {})
    now_on(k)
    k.post('pause', {'minutes': 5})
    go(k, DOCK)
    settle()
    check(k.state()['status'] == 'off' and k.state()['pause'], 'a new network during a pause: still paused', k.state())
    off(k)
    check(stays_off(k, STABLE), 'and nothing turns on afterwards', k.state())

    check('Cafe' not in (k.dir / 'status.json').read_text() and not any('Net' in t for t in lib.texts(k)), 'the network is named in no file and no event')

    # --- at start ----------------------------------------------------------------------------
    k.stop()
    k = start('network', fresh=False, net=[CAFE])
    check(now_on(k), 'started on a network that is not known (sign-in): on', k.state())
    k.post('pause', {'minutes': 5})
    k.stop()
    k = start('network', fresh=False, net=[CAFE])
    check(stays_off(k), 'started again after a pause: simply off', k.state())
    k.stop()
    k = start('network', fresh=False, net=[HOME])
    check(k.get('settings')['auto_on'] is True and lib.wait(lambda: net(k)['known'] is True, 3) and stays_off(k), 'the setting and the known ones are still there', net(k))
    k.stop()

    # --- at most 64, the longest unused goes first ------------------------------------------
    k = start('network-64')
    many = [f'wifi0 wifi 02:00:00:00:{i // 256:02x}:{i % 256:02x}' for i in range(1, 67)]

    def mark(line, want=None):
        lib.network(k, line)
        time.sleep(0.25)
        if want is None:
            k.post('network/known', {'known': True})
        return net(k)['known']

    for line in many[:64]:
        mark(line)
    check(mark(many[0], 'look') and mark(many[1], 'look'), '64 are kept')
    # using the first one again makes the second the oldest
    mark(many[0])
    mark(many[64])
    check(mark(many[0], 'look') is True and mark(many[1], 'look') is False and mark(many[2], 'look') is True, 'the longest unused goes first')
    saved = (k.dir / 'config.json').read_text().split('"networks":"')[1].split('"')[0]
    check(len(saved.split(',')) == 64, '64 on disk', len(saved.split(',')))
    k.stop()

    # --- Windows would have to ask ----------------------------------------------------------
    k = start('network-ask', auto=True, mode='everything')
    go(k, CAFE)
    settle()
    st = k.state()
    check(st['status'] == 'off' and 'Windows' in st['why'] and st['why'] in lib.texts(k), 'no helper: knet stays off and says why', st)
    check('started' not in lib.helper_log(k), 'and Windows was not asked', lib.helper_log(k))
    k.post('connect', {})
    check(now_on(k, 20), 'the user turns it on', k.state())
    off(k)
    go(k, BLIP)
    check(now_on(k, 20) and lib.carried(k) and lib.helper_log(k).count('started') == 1, 'with the helper still there it turns on by itself', k.state())
    off(k)
    k.stop()

    # --- after a trial that ran out only a click turns knet on ------------------------------------
    ran = b'{\n"settings":{"mode":"apps","auto_on":true,"check_address":false},\n"ran_out":1,\n"servers":[],\n"rules":[]\n}\n'
    k = start('network-ran', config=ran, net=[CAFE])
    settle()
    st = k.state()
    check(st['status'] == 'off' and not st['wanted'] and 'yourself' in st['why'], 'after a trial that ran out it does not turn itself on', st)
    k.stop()

    # --- old and new settings files -----------------------------------------------------------------
    old = b'{\n"settings":{"mode":"apps","proxy_port":2345,"check_address":false},\n"trackers_on":1,\n"servers":[],\n"rules":[]\n}\n'
    k = start('network-old', config=old, net=[CAFE])
    check(k.get('settings')['auto_on'] is False and k.get('settings')['proxy_port'] == 2345 and not net(k)['known'], 'a file from before: the setting is off', k.get('settings'))
    k.put('settings', {'auto_on': True})
    raw = (k.dir / 'config.json').read_text()
    check('"auto_on":true' in raw and '"networks":"' in raw, 'saved', raw)
    k.stop()
    # switched on in the very first moment, before knet has looked where it is
    k = start('network-soon', net=[CAFE], times=TIMES + ' 1500')
    k.put('settings', {'auto_on': True})
    raw = (k.dir / 'config.json').read_text()
    check('"networks":"' in raw and net(k)['known'], 'switched on right after the start: it waits until it knows the network, and remembers it', raw)
    settle()
    check(k.state()['status'] == 'off', 'and stays off there', k.state())
    k.stop()
    before = os.environ.get('KNET_OLD')
    if before:
        lib.EXE, mine = pathlib.Path(before), lib.EXE
        k = lib.Knet('network-old', fresh=False)
        started.append(k)
        check(k.get('settings')['proxy_port'] == 2345 and not (k.dir / 'config.broken.json').exists(), 'the program from before reads the new file', k.get('settings'))
        k.stop()
        lib.EXE = mine

    # --- the real network, read only ----------------------------------------------------------------------
    k = start('network-real', net=['real'])
    time.sleep(2)
    n = net(k)
    check(n['kind'] in ('wifi', 'cable', 'none') and isinstance(n['name'], str) and k.proc.poll() is None, 'the real network can be read')
    if n['kind'] != 'none':
        k.post('network/known', {'known': True})
        check(net(k)['known'] is True, 'and told apart: it can be marked')
    print(f"     here: {n['kind']}, a name of {len(n['name'])} letters")
    k.stop()
finally:
    for one in started:
        one.stop()
    lib.reg_clear()
lib.done()
