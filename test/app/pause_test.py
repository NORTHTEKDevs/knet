# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Pause: the normal connection for 5, 15 or 60 minutes, then on again by
itself. The clock is faked with <folder>\\pause.skip. Also `since` and the
status file for the desktop bar."""
import time

import desk
import lib

desk.enter()
lib.reg_clear()
BEFORE = {'ProxyEnable': 1, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
lib.reg_set('Internet', BEFORE)
BAT = lib.fake_helper()
check = lib.check


def paused(k):
    return k.state().get('pause')


def why_not(k, body):
    s, v = k.call('POST', 'pause', body)
    return s == 400 and v.get('error', '')


def on(k, seconds=20):
    return k.until('on', seconds)


def undone(k, port, paused=True):
    """As with "off"; only during a pause the process that watches stays."""
    return lib.wait(lambda: lib.reg('Internet') == BEFORE and (lib.only_watcher(k) if paused else not lib.children(k.proc.pid))
                    and not lib.listening(port) and not lib.reg('RunOnce'), 8)


server = lib.Server('srv-pause')
proxy = lib.free_port()
k = lib.Knet('pause', env={'KNET_HELPER': BAT})
started = [k]
try:
    k.put('settings', {'check_address': False, 'proxy_port': proxy, 'mode': 'browsers', 'try_first': False})
    other = k.post('servers/pair', {'code': server.code, 'name': 'Outside'})

    # --- off: nothing to pause -------------------------------------------------
    st = k.state()
    check(st.get('since') == 0 and 'pause' in st and st['pause'] is None, 'off: since 0, pause null', st)
    check(why_not(k, {'minutes': 5}), 'off: there is nothing to pause')
    f = lib.wait(lambda: (g := lib.status_file(k)) and g['server'] == 'Outside' and g['mode'] == 'browsers' and g, 5) or lib.status_file(k)
    check(f and set(f) == {'on', 'status', 'mode', 'server', 'paused_left', 'pid', 'at'} and f['pid'] == k.proc.pid and f['on'] is False and f['status'] == 'off'
          and f['mode'] == 'browsers' and f['server'] == 'Outside' and f['paused_left'] == 0 and abs(f['at'] - time.time()) < 30, 'the status file, off', f)
    seen = set()
    for i in range(25):
        seen.add((k.dir / 'status.json').stat().st_mtime_ns)
        time.sleep(0.1)
    check(len(seen) == 1, 'nothing changes, the file is not written again', len(seen))

    # --- since ------------------------------------------------------------------
    k.post('connect', {})
    check(on(k), 'on', k.state())
    time.sleep(2.2)
    st = k.state()
    check(isinstance(st['since'], int) and 2 <= st['since'] < 60, 'since counts the seconds the tunnel is up', st['since'])
    f = lib.wait(lambda: (g := lib.status_file(k)) and g['on'] and g, 5)
    check(f and f['status'] == 'on' and f['paused_left'] == 0, 'the status file, on', f)
    raw = str({n: v for n, v in f.items() if n not in ('pid', 'at')})
    check(str(server.port) not in raw and str(proxy) not in raw and '127.0.0.1' not in raw, 'no address and no port in it', raw)

    # --- the pause ---------------------------------------------------------------
    for bad in ({}, {'minutes': 7}, {'minutes': '5'}, {'minutes': 0}):
        check(why_not(k, bad), f'refused: {bad}')
    check(k.state()['status'] == 'on', 'and nothing happened')
    st = k.post('pause', {'minutes': 5})
    spare = lib.Server('srv-pause-2')
    k.post('servers/pair', {'code': spare.code})
    spare.stop()
    check(k.state()['server']['id'] == other['id'], 'a server paired during a pause does not take over', k.state()['server'])
    check(st['status'] == 'off' and st['pause'] and 295 <= st['pause']['left'] <= 300 and st['wanted'] is False and st['since'] == 0, 'paused: off, with the time left', st)
    check(undone(k, proxy), 'undone as "off" does it', f'{lib.reg("Internet")} {lib.children(k.proc.pid)}')
    st = k.state()
    check(not st['protection']['holding'] and not st['protection']['blocking'] and not st['proxy']['listening'], 'nothing is held', st['protection'])
    f = lib.wait(lambda: (g := lib.status_file(k)) and g['paused_left'] > 0 and g, 5)
    check(f and f['on'] is False and f['status'] == 'off' and 290 <= f['paused_left'] <= 300, 'the status file says paused', f)
    seen = set()
    for i in range(30):
        seen.add(lib.read_whole(k.dir / 'status.json'))
        time.sleep(0.1)
    check(2 <= len(seen) <= 5, 'the time left counts down in the file, at most once a second', len(seen))
    check(why_not(k, {'minutes': 5}), 'no pause in a pause')
    lib.skip(k, 240)
    check(lib.wait(lambda: (p := paused(k)) and p['left'] <= 60, 3) and k.state()['status'] == 'off', 'four minutes later: still paused', k.state())
    lib.skip(k, 301)
    st = on(k)
    check(st and st['pause'] is None and st['mode'] == 'browsers' and st['server']['id'] == other['id'], 'the time is up: on again, same mode and server', k.state())
    check(lib.reg('Internet').get('ProxyServer') == f'127.0.0.1:{proxy}', 'and the browsers go through knet again')
    check(any('pause' in t.lower() and 'on again' in t for t in lib.texts(k)), 'an event says so', lib.texts(k))

    # --- off and on during a pause ------------------------------------------------
    lib.skip(k, 0)
    k.post('pause', {'minutes': 15})
    check(895 <= paused(k)['left'] <= 900, '15 minutes', paused(k))
    st = k.post('disconnect')
    check(st['status'] == 'off' and st['pause'] is None, '"off" during a pause forgets it', st)
    lib.skip(k, 3600)
    time.sleep(1)
    check(k.state()['status'] == 'off', 'and it stays off', k.state())
    lib.skip(k, 0)
    k.post('connect', {})
    on(k)
    k.post('pause', {'minutes': 60})
    check(3595 <= paused(k)['left'] <= 3600, '60 minutes', paused(k))
    st = k.post('connect', {})
    check(st['pause'] is None and on(k), '"on" during a pause: on again now', k.state())
    k.post('disconnect')
    check(undone(k, proxy, False), 'off at the end')

    # --- it survives no restart -----------------------------------------------------
    k.put('settings', {'connect_on_start': True})
    for how in ('quit', 'ended hard'):
        k.post('connect', {})
        on(k)
        k.post('pause', {'minutes': 5})
        check(undone(k, proxy), f'{how}: paused')
        if how == 'quit':
            k.stop()
            check(not (k.dir / 'status.json').exists(), 'quit deletes the status file')
        else:
            k.proc.kill()
            k.proc.wait(5)
        k = lib.Knet('pause', env={'KNET_HELPER': BAT}, fresh=False)
        started.append(k)
        time.sleep(1.5)
        st = k.state()
        check(st['status'] == 'off' and st['pause'] is None, f'{how}: started again it is simply off, also with "turn on when it starts"', st)
        check(any('paused' in t and 'off' in t for t in lib.texts(k)), f'{how}: and an event says so', lib.texts(k))
    k.stop()
    k = lib.Knet('pause', env={'KNET_HELPER': BAT, 'KNET_TEST_WINDOW': '1'}, fresh=False)
    started.append(k)
    check(on(k), 'only that once: the next start turns on again', k.state())
    k.put('settings', {'connect_on_start': False, 'keep_running': False})

    # --- the window is closed during a pause ----------------------------------------
    k.post('pause', {'minutes': 5})
    window = lib.wait(lambda: next(iter(desk.windows(pids=[p for p, _ in lib.children(k.proc.pid)])), None), 10)
    check(window, 'knet has its window')
    window.close()
    check(lib.wait(lambda: not window.there() and not lib.alive(window.pid), 6), 'its X closes it')
    time.sleep(3)
    check(k.proc.poll() is None, 'closing the window during a pause does not end knet')
    k.put('settings', {'keep_running': True})
    lib.skip(k, 301)
    check(on(k), 'and it comes back on', k.state())
    lib.skip(k, 0)

    # --- mode everything --------------------------------------------------------------
    k.put('settings', {'mode': 'everything'})
    check(lib.wait(lambda: lib.carried(k) and k.state()['status'] == 'on', 20), 'mode everything: on', k.state())
    starts = lib.helper_log(k).count('started')
    k.post('pause', {'minutes': 5})
    check(lib.wait(lambda: lib.heard(k, 'down') and not lib.carried(k), 8), 'the pause lifts the block: the helper is told down', lib.helper_log(k))
    # the stand-in writes "heard down" before knet has taken its answer in
    def lifted():
        st = k.state()
        return st['status'] == 'off' and not st['protection']['holding'] and not st['protection']['blocking']
    check(lib.wait(lifted, 3), 'nothing blocks and nothing says on', k.state())
    lib.skip(k, 301)
    check(lib.wait(lambda: k.state()['status'] == 'on' and lib.carried(k), 20) and lib.helper_log(k).count('started') == starts, 'on again with the same helper, no Windows question', lib.helper_log(k))

    lib.skip(k, 0)
    k.post('pause', {'minutes': 5})
    lib.wait(lambda: not lib.carried(k), 8)
    lib.tell(k, 'die')
    check(lib.wait(lambda: not [n for _, n in lib.children(k.proc.pid) if n.lower().startswith('python')], 10), 'the helper goes away during the pause')
    time.sleep(0.5)
    lib.tell(k, '')
    lib.skip(k, 301)
    st = lib.wait(lambda: (s := k.state())['pause'] is None and s, 5)
    time.sleep(1.5)
    st = k.state()
    check(st['status'] == 'off' and 'Windows' in st['why'] and st['wanted'] is False, 'Windows would have to ask: knet stays off and says why', st)
    check(lib.helper_log(k).count('started') == starts, 'and did not ask', lib.helper_log(k))
    check(st['why'] in lib.texts(k), 'an event too', lib.texts(k))

    # --- approved once: the service starts without a question, so it does come back ---
    lib.skip(k, 0)
    check(k.post('service/install', {})['service'] == 'ready' and k.state()['service'] == 'ready', 'approved once', k.state()['service'])
    k.post('connect', {})
    check(on(k), 'on by hand', k.state())
    starts = lib.helper_log(k).count('started')
    k.post('pause', {'minutes': 5})
    lib.wait(lambda: not lib.carried(k), 8)
    lib.tell(k, 'die')
    check(lib.wait(lambda: not [n for _, n in lib.children(k.proc.pid) if n.lower().startswith('python')], 10), 'the helper goes away during the pause again')
    time.sleep(0.5)
    lib.tell(k, '')
    lib.skip(k, 301)
    check(lib.wait(lambda: k.state()['status'] == 'on' and lib.carried(k), 20) and lib.helper_log(k).count('started') == starts + 1,
          'approved once: the pause ends with everything on again', k.state())
    k.post('disconnect')
    check(lib.wait(lambda: k.state()['status'] == 'off' and not k.state()['protection']['holding'], 8), 'off', k.state())
    check(k.post('service/remove', {})['service'] == 'none', 'the approval is taken back', k.state()['service'])

    # --- during the trial minute --------------------------------------------------------
    k.put('settings', {'try_first': True})
    lib.tell(k, '30', 'helper.trial')
    k.post('connect', {})
    check(lib.wait(lambda: k.state()['status'] == 'on' and k.state()['trial'], 20), 'a trial', k.state())
    check(why_not(k, {'minutes': 5}), 'no pause before Keep or Go back')
    k.post('disconnect')
    check(lib.wait(lambda: not lib.carried(k) and k.state()['protection']['helper'] == 'off', 8), 'off again', k.state())

    # --- a helper that cannot undo: no pause is promised ----------------------------
    k.put('settings', {'try_first': False})
    lib.skip(k, 0)
    k.post('connect', {})
    check(on(k), 'on again by hand', k.state())
    lib.tell(k, 'faildown')
    k.post('pause', {'minutes': 5})
    st = lib.wait(lambda: (s := k.state())['why'] and s['pause'] is None and s, 8)
    check(st and st['status'] != 'on' and 'could not' in st['why'], 'the block could not be lifted: the pause is dropped and it says so', k.state())
    lib.tell(k, '')
    k.post('disconnect')

finally:
    for one in started:
        one.stop()
    server.stop()
    lib.reg_clear()
lib.done()
