# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The rules of the switch (docs/architecture.md): what is in place goes away
only when the user says so, the new mode's protection holds and the tunnel
works, the trial minute runs out, or (mode everything, kill switch off) after 10
seconds without a tunnel. The helper is a stand-in, the Windows proxy is a test
key. Names of sections as arguments run only those."""
import shutil
import socket
import sys
import threading
import time

import lib

BEFORE = {'ProxyEnable': 1, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
BAT = lib.fake_helper()
PORT = lib.free_port()
SERVERS = {}


def server(name):
    if name not in SERVERS:
        SERVERS[name] = lib.Server('srv-protect-' + name)
    s = SERVERS[name]
    if s.proc.poll() is not None:
        s.start()
    return s


def ours(port=None):
    r = lib.reg('Internet')
    return r.get('ProxyEnable') == 1 and r.get('ProxyServer') == f'127.0.0.1:{port or PORT}'


class Watch:
    """Looks at the Windows proxy all the time: was it ever not knet's?"""

    def __init__(self):
        self.gaps, self.on = 0, True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while self.on:
            if not ours():
                self.gaps += 1
            time.sleep(0.01)

    def end(self):
        self.on = False
        self.thread.join()
        return self.gaps


def start(name, mode='browsers', settings=None, **kw):
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    k = lib.Knet('protect-' + name, env={'KNET_HELPER': BAT}, **kw)
    k.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': mode})
    # apart: the old program does not know all of them and takes all or nothing
    for name, value in (settings or {}).items():
        k.call('PUT', 'settings', {name: value})
    return k


def pair(k, name, who=None):
    return k.post('servers/pair', {'code': server(who or name).code, 'name': name})['id']


def prot(k):
    return k.state()['protection']


def texts(k):
    return [e['text'] for e in k.get('events?after=0')]


def until(k, what, seconds=15):
    return lib.wait(lambda: what(k.state()), seconds)


def on_with(k, mode=None, sid=None, seconds=20):
    body = {}
    if mode:
        body['mode'] = mode
    if sid:
        body['server'] = sid
    k.post('connect', body)
    return until(k, lambda s: s['status'] == 'on', seconds)


def check(ok, what, more=''):
    return lib.check(bool(ok), what, str(more))


# --- R1, R2: a new wish does not take the protection away --------------------

def switching_browsers(k):
    a, b = pair(k, 'a'), pair(k, 'b')
    check(on_with(k, sid=a) and ours(), 'on in browsers mode', k.state())
    server('b').stop()
    w = Watch()
    k.post('connect', {'server': b})
    check(until(k, lambda s: s['status'] == 'problem'), 'switch to a dead server: problem', k.state())
    time.sleep(3)
    check(ours() and prot(k).get('holding'), 'R2 Windows stays pointed at knet while that server is away', lib.reg('Internet'))
    st = k.state()
    check(st.get('wanted') and st.get('retrying') and st['proxy']['listening'], 'and knet says it keeps trying', st)
    k.post('connect', {})
    time.sleep(4)
    check(ours(), 'Connect again while it is away: still pointed at knet', lib.reg('Internet'))
    check(on_with(k, sid=a), 'and back to the living server', k.state())
    server('a').stop()
    check(until(k, lambda s: s['status'] == 'problem', 20), 'the server dies: problem', k.state())
    k.post('connect', {})
    time.sleep(4)
    check(ours(), 'Try again while it is away: still pointed at knet', lib.reg('Internet'))
    server('a').start()
    check(until(k, lambda s: s['status'] == 'on', 40), 'on again when it returns', k.state())
    gaps = w.end()
    check(gaps == 0, 'the Windows proxy was never anybody else\'s through all of this', gaps)
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet') == BEFORE, 8), 'off puts back what was there before', lib.reg('Internet'))


def switching_everything(k):
    a, b = pair(k, 'a'), pair(k, 'b')
    check(on_with(k, sid=a), 'on in mode everything', k.state())
    server('b').stop()
    k.post('connect', {'server': b})
    check(until(k, lambda s: s['status'] == 'blocked'), 'switch to a dead server: blocked', k.state())
    check(any(f' {SERVERS['b'].port} ' in l for l in lib.heard(k, 'up')), 'R5 the helper gets the new server before knet calls it', lib.heard(k, 'up'))
    k.post('connect', {})
    time.sleep(4)
    st = until(k, lambda s: s['status'] == 'blocked')
    check(st and lib.carried(k) and not lib.heard(k, 'down'), 'R1 Try again: blocked again, the link never goes down', f'{k.state()["status"]} {k.state()["why"]} {texts(k)[-6:]}')
    check(on_with(k, sid=a) and not lib.heard(k, 'down'), 'back to the living server, never down', lib.helper_log(k))
    check(lib.helper_log(k).count('started') == 1, 'and one Windows question in all', lib.helper_log(k))


# --- R3: what the other side says never undoes anything ----------------------

def other_certificate(k):
    for mode, status in (('browsers', 'problem'), ('everything', 'blocked')):
        a = pair(k, 'a')
        check(on_with(k, mode, a), f'{mode}: on', k.state())
        s = server('a')
        s.stop()
        for f in ('cert.pem', 'key.pem'):
            shutil.copy(s.folder / f, s.folder / (f + '.was'))
            (s.folder / f).unlink()
        lib.setup_code(s.folder, s.port)
        s.start()
        st = until(k, lambda x: x['status'] == status and 'certificate' in x['why'], 30)
        check(st, f'R3 {mode}: another certificate is a {status} with a sentence', k.state())
        time.sleep(3)
        st = k.state()
        held = ours() if mode == 'browsers' else lib.carried(k) and st['protection']['blocking']
        check(held and st['protection'].get('holding'), f'R3 {mode}: and nothing is taken away', f'{lib.reg("Internet")} {lib.helper_log(k)}')
        check(st.get('retrying'), f'{mode}: knet goes on trying', st)
        s.stop()
        for f in ('cert.pem', 'key.pem'):
            shutil.copy(s.folder / (f + '.was'), s.folder / f)
        s.start()
        check(until(k, lambda x: x['status'] == 'on', 45), f'{mode}: on by itself when the right server answers again', k.state())
        check(texts(k).count('The tunnel was lost.') <= 2, 'without a flood of events', texts(k))
        k.post('disconnect')


def refused_code_first(k):
    """Nothing held yet: a wrong code is still tried again, an own fault is not."""
    a = pair(k, 'a')
    s = server('a')
    s.stop()
    shutil.copy(s.folder / 'token', s.folder / 'token.was')
    (s.folder / 'token').unlink()
    lib.setup_code(s.folder, s.port)
    s.start()
    k.post('connect', {'server': a})
    check(until(k, lambda x: x['status'] == 'problem', 30), 'wrong code at the first connect: problem', k.state())
    st = k.state()
    check(st.get('retrying') and not st['protection'].get('holding') and lib.reg('Internet') == BEFORE, 'R3 nothing held, and it goes on trying', st)
    k.post('disconnect')
    s.stop()
    shutil.copy(s.folder / 'token.was', s.folder / 'token')
    s.start()


def taken_run():
    """A port and the twenty after it, all taken, so that knet finds none near it: (the first, the sockets)."""
    while True:
        first, held = lib.free_port(), []
        try:
            for port in range(first, first + 21):
                s = socket.socket()
                held.append(s)
                s.bind(('127.0.0.1', port))
                s.listen()
            return first, held
        except OSError:
            for s in held:
                s.close()


def port_taken(k):
    a = pair(k, 'a')
    # the port and the twenty after it, all taken
    first, held = taken_run()
    k.put('settings', {'proxy_port': first})
    k.post('connect', {'server': a})
    check(until(k, lambda x: x['status'] == 'problem'), 'the port and the twenty after it are taken: problem', k.state())
    st = k.state()
    check(st.get('wanted') is False and st.get('retrying') is False and str(first) in st['why'] and 'another program' in st['why'],
          'own fault with nothing held: knet gives up, the switch says off, and it names the port that was chosen', st)
    check(k.get('settings')['proxy_port'] == first and not any('knet took' in x for x in texts(k)), 'the setting is as it was, and no port was taken', k.get('settings'))
    for s in held:
        s.close()
    # only the port itself is taken
    with socket.socket() as taken:
        taken.bind(('127.0.0.1', 0))
        taken.listen()
        wanted = taken.getsockname()[1]
        k.put('settings', {'proxy_port': wanted})
        k.post('connect', {'server': a})
        check(until(k, lambda x: x['status'] == 'on'), 'a taken port: knet turns on all the same', k.state())
        got = k.state()['proxy']['port']
        check(wanted < got <= wanted + 20 and lib.listening(got) and k.get('settings')['proxy_port'] == got, 'on the next free port, which the settings show', f'{wanted} {got}')
        check(until(k, lambda x: ours(got), 5), 'and Windows is pointed at that one', lib.reg('Internet'))
        said = [x for x in texts(k) if str(wanted) in x and str(got) in x]
        check(got != wanted and len(said) == 1 and 'another program' in said[0] and said[0].endswith('.'), 'What happened names both ports, once', texts(k)[-3:])
    k.put('settings', {'proxy_port': PORT})
    # knet refuses a taken port with a sentence while its proxy listens; while it is moving to another
    # port it takes the number and goes back by itself. So wait until the move is over.
    check(until(k, lambda x: x['status'] == 'on' and x['proxy']['port'] == PORT and lib.listening(PORT)), 'another port connects', k.state())
    with socket.socket() as taken:
        taken.bind(('127.0.0.1', 0))
        taken.listen()
        other = taken.getsockname()[1]
        code, said = k.call('PUT', 'settings', {'proxy_port': other})
        check(code == 400 and str(other) in str(said) and 'another program' in str(said), 'a new port that is taken: refused with the sentence', f'{code} {said}')
        time.sleep(1)
        check(ours() and lib.listening(PORT) and prot(k).get('holding') and k.state()['status'] == 'on', 'R3 and knet goes on on the old port', f'{lib.reg("Internet")} {k.state()}')
        check(k.get('settings')['proxy_port'] == PORT and k.state()['proxy']['port'] == PORT, 'which the settings show', k.get('settings'))


# --- every change of mode, with a server that answers and one that does not ---

def held(k, mode):
    if mode == 'browsers':
        return ours()
    if mode == 'apps':
        return lib.listening(PORT)
    return lib.carried(k)


def every_mode(k):
    a, b = pair(k, 'a'), pair(k, 'b')
    modes = ('apps', 'browsers', 'everything')
    for old in modes:
        for new in modes:
            if old == new:
                continue
            k.post('disconnect')
            server('b').stop()
            if not check(on_with(k, old, a), f'{old}: on', k.state()):
                continue
            k.post('connect', {'mode': new, 'server': b})
            until(k, lambda s: s['status'] in ('problem', 'blocked'))
            time.sleep(1)
            check(held(k, old) and prot(k).get('holding'), f'R1 {old} -> {new}, dead server: the {old} protection stays', f'{k.state()} {lib.reg("Internet")}')
            server('b').start()
            st = until(k, lambda s: s['status'] == 'on', 40)
            time.sleep(0.3)
            want = {'apps': (False, False, True), 'browsers': (True, False, True), 'everything': (False, True, False)}[new]
            got = (ours(), lib.carried(k), lib.listening(PORT))
            check(st and got == want, f'R1 {old} -> {new}, then it answers: only the {new} protection (proxy, link, port)', f'{got} {k.state()}')
            k.post('connect', {'mode': old, 'server': a})
            until(k, lambda s: s['status'] == 'on')
            k.post('connect', {'mode': new})
            st = until(k, lambda s: s['status'] == 'on', 40)
            time.sleep(0.3)
            got = (ours(), lib.carried(k), lib.listening(PORT))
            check(st and got == want, f'{old} -> {new} with a living server', f'{got} {k.state()}')
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet') == BEFORE and not lib.carried(k), 8), 'off at the end: all gone', lib.helper_log(k))


# --- R7: kill switch, home network, QUIC ------------------------------------

def settings_at_once(k):
    a = pair(k, 'a')
    check(on_with(k, sid=a), 'on in mode everything', k.state())
    for state in ('on', 'blocked'):
        if state == 'blocked':
            server('a').stop()
            check(until(k, lambda s: s['status'] == 'blocked', 20), 'the server dies: blocked', k.state())
        for body, tail in (({'kill_switch': False}, '0 1 1'), ({'lan': 'block'}, '0 0 1'), ({'block_quic': False}, '0 0 0'), ({'kill_switch': True, 'lan': 'direct', 'block_quic': True}, '1 1 1')):
            k.put('settings', body)
            ok = lib.wait(lambda: lib.heard(k, 'up')[-1].split()[-4:-1] == tail.split(), 3)
            check(ok, f'R7 {state}: {body} reaches the helper at once', lib.heard(k, 'up')[-1])
            if state == 'blocked' and not body.get('kill_switch', True):
                check(until(k, lambda s: s['status'] == 'problem', 3), 'kill switch off while blocked: no longer "blocked"', k.state())
            if state == 'blocked' and body.get('kill_switch'):
                check(until(k, lambda s: s['status'] == 'blocked', 3), 'kill switch on again: blocked', k.state())
    server('a').start()
    check(until(k, lambda s: s['status'] == 'on', 40), 'on again', k.state())
    lib.tell(k, 'failchange')
    before = len(lib.heard(k, 'up'))
    k.put('settings', {'block_quic': False})
    check(lib.wait(lambda: 'The change could not be made.' in texts(k), 5), 'R7 a change the helper cannot make: an event', texts(k))
    check(lib.wait(lambda: len(lib.heard(k, 'up')) >= before + 2, 8), 'and it is tried again', lib.heard(k, 'up')[before:])
    check(len(lib.heard(k, 'up')) <= before + 8 and texts(k).count('The change could not be made.') == 1, 'not in a flood', f'{len(lib.heard(k, "up")) - before} {texts(k)}')
    lib.tell(k, '')
    check(lib.wait(lambda: lib.heard(k, 'up')[-1].endswith(' 1 1 0 0') and len(lib.heard(k, 'up')) > before + 2, 8), 'and made when it can', lib.heard(k, 'up')[-3:])


# --- R4: kill switch off and a loss ------------------------------------------

def no_kill_switch(k):
    a = pair(k, 'a')
    k.put('settings', {'kill_switch': False})
    check(on_with(k, sid=a), 'on in mode everything without kill switch', k.state())
    server('a').stop()
    check(until(k, lambda s: s['status'] == 'problem', 20), 'server dies: problem', k.state())
    lost = time.time()
    time.sleep(5)
    check(not lib.heard(k, 'down') and prot(k).get('holding'), 'R4 the first seconds: nothing leaves', lib.helper_log(k))
    down = lib.wait(lambda: lib.heard(k, 'down'), 20)
    took = time.time() - lost
    check(down and 8 <= took + 0.5 and lib.within(took, 16), f'R4 link_down about 10 s after the loss ({took:.1f} s)', lib.helper_log(k))
    # the helper has written down what it was told; knet hears of it a moment later
    lib.wait(lambda: any('normal connection' in t for t in texts(k)), 5)
    st = k.state()
    check(st['status'] == 'problem' and 'normal connection' in st['why'] and not st['protection'].get('holding') and st.get('retrying'), 'and the screen says so', st)
    check(any('normal connection' in t for t in texts(k)), 'and an event', texts(k))
    ups = len(lib.heard(k, 'up'))
    k.put('settings', {'kill_switch': True})
    check(lib.wait(lambda: len(lib.heard(k, 'up')) > ups and lib.carried(k), 3), 'kill switch on in that state: link_up at once', lib.helper_log(k))
    check(until(k, lambda s: s['status'] == 'blocked', 3), 'and it is blocked', k.state())
    k.put('settings', {'kill_switch': False})
    check(lib.wait(lambda: not lib.carried(k), 5), 'off again: the loss is older than 10 s, so the link goes down at once', lib.helper_log(k))
    server('a').start()
    check(until(k, lambda s: s['status'] == 'on', 40) and lib.carried(k), 'R4 up again as soon as the server answers', k.state())
    check(lib.helper_log(k).count('started') == 1, 'without a new Windows question', lib.helper_log(k))
    server('a').stop()
    until(k, lambda s: s['status'] == 'problem', 20)
    lib.wait(lambda: not lib.carried(k), 20)
    k.post('disconnect')
    check(until(k, lambda s: s['status'] == 'off' and not s.get('wanted'), 5), 'off from there', k.state())


def no_kill_switch_other_mode(k):
    """R4 is about the link, whatever mode is wanted: here the next one cannot start."""
    a = pair(k, 'a')
    k.put('settings', {'kill_switch': False})
    check(on_with(k, sid=a), 'on in mode everything without kill switch', k.state())
    # its port and the twenty after it are taken: knet finds no free one near it
    first, held = taken_run()
    k.put('settings', {'proxy_port': first})
    k.post('connect', {'mode': 'apps'})
    until(k, lambda s: s['status'] == 'problem')
    st = k.state()
    check(st['status'] == 'problem' and 'another program' in st['why'] and lib.carried(k), 'mode apps cannot start, its port is taken: the link stays', f'{st} {lib.helper_log(k)}')
    check(lib.wait(lambda: not lib.carried(k), 14), 'R4 after 10 seconds the normal connection is back', lib.helper_log(k))
    # the helper has its word a moment before the screen has the sentence
    lib.wait(lambda: 'normal connection' in k.state()['why'], 5)
    st = k.state()
    check(st['status'] == 'problem' and 'another program' in st['why'] and 'normal connection' in st['why'] and 'keeps trying' not in st['why'], 'the screen says why, and that the connection is back', st)
    for s in held:
        s.close()
    k.put('settings', {'proxy_port': PORT})
    check(until(k, lambda s: s['status'] == 'on') and k.state()['mode'] == 'apps', 'a free port: on', k.state())


# --- R6: the server's addresses ----------------------------------------------

def by_name(k):
    s = server('a')
    keys = k.post('servers/pair', {'code': s.code, 'name': 'named'})['id']
    k.stop()
    cfg = k.dir / 'config.json'

    def rename(host, drop_last=False):
        lines = cfg.read_text(encoding='utf-8').split('\n')
        out = []
        for line in lines:
            if f'"id":"{keys}"' in line:
                import json
                row = json.loads(line.rstrip(','))
                row['host'] = host
                if drop_last:
                    row.pop('last', None)
                line = json.dumps(row, separators=(',', ':')) + (',' if line.endswith(',') else '')
            out.append(line)
        cfg.write_text('\n'.join(out), encoding='utf-8')

    rename('localhost', True)
    k2 = lib.Knet('protect-' + k.dir.name[8:], env={'KNET_HELPER': BAT}, fresh=False)
    try:
        check(on_with(k2, sid=keys), 'a server by name: on', k2.state())
        check('"last":"' in cfg.read_text(encoding='utf-8'), 'R6 the addresses that worked are in config.json', cfg.read_text(encoding='utf-8'))
        s.stop()
        until(k2, lambda x: x['status'] == 'blocked', 20)
        time.sleep(2)
        s.start()
        check(until(k2, lambda x: x['status'] == 'on', 45), 'R6 reconnects while the link is up (the lookup around knet finds nothing here)', k2.state())
        k2.post('disconnect')
        k2.stop()
        rename('gone.invalid')
        k2 = lib.Knet('protect-' + k.dir.name[8:], env={'KNET_HELPER': BAT}, fresh=False)
        check(on_with(k2, sid=keys), 'R6 the name stops resolving: the last addresses are used', k2.state())
        k2.post('disconnect')
        k2.stop()
        rename('gone.invalid', True)
        k2 = lib.Knet('protect-' + k.dir.name[8:], env={'KNET_HELPER': BAT}, fresh=False)
        k2.post('connect', {'server': keys})
        check(until(k2, lambda x: 'could not be found' in x['why']) and k2.state().get('retrying'), 'no name and no last address: said, and tried again', k2.state())
    finally:
        k2.stop()


# --- R14: what is worth trying at once ----------------------------------------

def at_once(k):
    a = pair(k, 'a')
    check(on_with(k, sid=a), 'on in mode everything', k.state())
    lib.tell(k, 'blocked')
    check(until(k, lambda s: s['status'] == 'blocked'), 'the helper says blocked', k.state())
    # by now the next try of its own is some seconds away
    time.sleep(12)
    lib.tell(k, '')
    started = time.time()
    check(until(k, lambda s: s['status'] == 'on', 30) and lib.within(time.time() - started, 2), f'R14 the helper is up again: tried at once ({time.time() - started:.1f} s)', k.state())
    server('a').stop()
    until(k, lambda s: s['status'] == 'blocked', 20)
    time.sleep(12)
    server('a')
    started = time.time()
    k.post('connect', {})
    check(until(k, lambda s: s['status'] == 'on', 30) and lib.within(time.time() - started, 3), f'R14 Connect: tried at once ({time.time() - started:.1f} s)', k.state())


# --- R8: somebody else changes the Windows proxy -----------------------------

def proxy_changed(k):
    a = pair(k, 'a')
    check(on_with(k, sid=a) and ours(), 'on in browsers mode', k.state())
    theirs = {'ProxyEnable': 1, 'ProxyServer': '10.9.9.9:3128'}
    lib.reg_set('Internet', theirs)
    sentence = 'Windows no longer sends the browsers through knet. Turn knet off and on again.'
    st = until(k, lambda s: s['status'] == 'problem' and s['why'] == sentence, 4)
    check(st, 'R8 noticed and said', k.state())
    check(not prot(k).get('holding') and not k.state().get('retrying'), 'not called holding, and nothing to retry', k.state())
    time.sleep(3)
    check(lib.reg('Internet')['ProxyServer'] == '10.9.9.9:3128', 'never set back behind the user\'s back', lib.reg('Internet'))
    lib.reg_set('Internet', {'ProxyServer': f'127.0.0.1:{PORT}'})
    check(until(k, lambda s: s['status'] == 'on' and s['why'] == '', 4), 'put back by the user: on again', k.state())
    lib.reg_set('Internet', {'ProxyEnable': 0})
    check(until(k, lambda s: s['status'] == 'problem', 4), 'switched off in Windows: noticed', k.state())
    check(on_with(k) and ours(), 'R8 Connect takes it again', lib.reg('Internet'))
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet') == BEFORE, 8), 'off puts back what was there first', lib.reg('Internet'))
    check(on_with(k), 'on', k.state())
    lib.reg_set('Internet', theirs)
    until(k, lambda s: s['status'] == 'problem', 4)
    check(on_with(k) and ours(), 'Connect over somebody else\'s proxy', lib.reg('Internet'))
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet').get('ProxyServer') == '10.9.9.9:3128', 8), 'off then puts theirs back', lib.reg('Internet'))
    # changed while a silent server is being asked, which takes 10 seconds
    b = pair(k, 'b')
    check(on_with(k, sid=a) and ours(), 'on again', k.state())
    lib.suspend(server('b').proc.pid)
    try:
        k.post('connect', {'server': b})
        time.sleep(1)
        lib.reg_set('Internet', theirs)
        st = lib.wait(lambda: (s := k.state())['protection']['holding'] is False and s, 5)
        check(st, 'changed in the middle of connecting: not called holding', k.state())
    finally:
        lib.suspend(server('b').proc.pid, False)
    k.post('disconnect')


# --- R9: the helper dies -------------------------------------------------------

def helper_dies(k):
    a = pair(k, 'a')
    check(on_with(k, sid=a), 'on in mode everything', k.state())
    lib.tell(k, 'die')
    sentence = 'The Windows part of knet stopped, so this PC uses its normal connection. Turn knet on again.'
    st = until(k, lambda s: s['status'] == 'problem' and s['why'] == sentence, 10)
    check(st, 'R9 the sentence says the PC uses its normal connection', k.state())
    lib.tell(k, '')
    time.sleep(4)
    st = k.state()
    check(not st['protection'].get('holding') and st['protection']['helper'] == 'off' and not st.get('retrying'), 'nothing held, no retry', st)
    check(lib.helper_log(k).count('started') == 1, 'R9 no new Windows question by itself', lib.helper_log(k))
    check(on_with(k), 'Connect asks again and it is on', k.state())
    # it dies while the link is already down again (no kill switch)
    k.put('settings', {'kill_switch': False})
    server('a').stop()
    lib.wait(lambda: not lib.carried(k), 30)
    lib.tell(k, 'die')
    time.sleep(1)
    lib.tell(k, '')
    server('a').start()
    check(until(k, lambda s: s['why'] == sentence, 40), 'it died while the link was down: same words', k.state())
    time.sleep(2)
    check(lib.helper_log(k).count('started') == 2, 'and no question by itself', lib.helper_log(k))


# --- R10, R15: the trial minute ----------------------------------------------

def trial(k):
    a = pair(k, 'a')
    check(k.get('settings').get('try_first') is True, 'try_first is on at first', k.get('settings'))
    lib.tell(k, '4', 'helper.trial')
    k.post('connect', {'server': a})
    check(until(k, lambda s: s['status'] == 'on' and (s.get('trial') or {}).get('left', 0) > 0, 15), 'first time: on with a trial', k.state())
    check(lib.heard(k, 'up')[-1].endswith(' 1'), 'the helper is asked for a trial', lib.heard(k, 'up'))
    st = until(k, lambda s: s['status'] == 'off', 12)
    words = 'The minute was over without Keep, so knet turned itself off. Your normal connection is back.'
    check(st and k.state()['why'] == words and words in texts(k), 'R10 knet turns itself off and says why', f'{k.state()} {texts(k)}')
    ups = len(lib.heard(k, 'up'))
    time.sleep(5)
    st = k.state()
    check(st['status'] == 'off' and not st.get('wanted') and not st['protection'].get('holding') and len(lib.heard(k, 'up')) == ups, 'and stays off: no retry', st)
    k.put('settings', {'connect_on_start': True})
    k.stop()
    k2 = lib.Knet('protect-trial', env={'KNET_HELPER': BAT}, fresh=False)
    try:
        time.sleep(3)
        check(k2.state()['status'] == 'off', 'R10 not by "turn on when it starts" either', k2.state())
        lib.tell(k2, '6', 'helper.trial')
        check(on_with(k2), 'the user turns it on again: a new trial', k2.state())
        k2.post('disconnect')
        check(k2.get('settings').get('try_first') is True and k2.state().get('trial') is None and k2.state()['why'] == '', '"Go back now" is a plain off', k2.state())
        lib.wait(lambda: not lib.carried(k2), 5)
        check(on_with(k2), 'again', k2.state())
        n = k2.state().get('changes', 0)
        s, v = k2.call('POST', 'keep', {})
        check(s == 200 and v.get('trial') is None and v.get('status') == 'on', 'Keep answers the state', f'{s} {v}')
        check(k2.get('settings').get('try_first') is False and k2.state().get('changes', 0) > n, 'try_first is off and "changes" grew', k2.get('settings'))
        time.sleep(8)
        check(k2.state()['status'] == 'on', 'it stays on after the time', k2.state())
        k2.post('disconnect')
        lib.wait(lambda: not lib.carried(k2), 5)
        check(on_with(k2) and lib.heard(k2, 'up')[-1].endswith(' 0') and k2.state().get('trial') is None, 'kept: no more trials', lib.heard(k2, 'up')[-1])
        k2.post('disconnect')
        lib.wait(lambda: not lib.carried(k2), 5)
        # the helper goes away during a trial
        k2.put('settings', {'try_first': True})
        lib.tell(k2, '30', 'helper.trial')
        check(on_with(k2) and k2.state().get('trial'), 'a trial again', k2.state())
        lib.tell(k2, 'die')
        check(until(k2, lambda s: s['status'] == 'off' and s['why'] == words, 8), 'R10 the helper gone during the trial: the same', k2.state())
        lib.tell(k2, '')
        check(on_with(k2) and k2.state().get('trial'), 'once more a trial', k2.state())
        check(on_with(k2, 'browsers') and lib.wait(lambda: k2.state().get('trial') is None, 3), 'leaving mode everything ends it: no trial card', k2.state())
    finally:
        k2.stop()


# --- R11: left over from a knet that was ended hard ---------------------------

def leftover(k):
    a = pair(k, 'a')
    k.stop()
    for way in ('restore', 'connect'):
        k2 = lib.Knet('protect-leftover', env={'KNET_HELPER': BAT}, fresh=False, files={'leftover': ''})
        try:
            st = k2.state()
            p = st['protection']
            check(st['status'] == 'blocked' and p.get('leftover') and p.get('holding') and p['blocking'] and 'ended while it was protecting' in st['why'],
                  'R11 blocked, left from before', st)
            k2.post('disconnect')
            time.sleep(0.5)
            check(k2.state()['status'] == 'blocked', 'Turn off cannot lift it, and does not claim to', k2.state())
            if way == 'restore':
                s, v = k2.call('POST', 'restore', {})
                check(s == 200 and v.get('status') in ('blocked', 'off'), 'POST /api/restore answers the state', f'{s} {v}')
                check(until(k2, lambda x: x['status'] == 'off' and not x['protection'].get('leftover'), 10) and lib.heard(k2, 'down'), 'restore: the helper says down, then off', f'{k2.state()} {lib.helper_log(k2)}')
                check(k2.state()['why'] == '' and not k2.state()['protection'].get('holding'), 'and nothing is held', k2.state())
            else:
                check(on_with(k2, 'everything', a) and not prot(k2).get('leftover'), 'Turn on again: the new helper takes over', k2.state())
        finally:
            k2.stop()
        (k.dir / 'leftover').unlink(missing_ok=True)
        (k.dir / 'helper.log').unlink(missing_ok=True)
    k2 = lib.Knet('protect-leftover', env={'KNET_HELPER': BAT}, fresh=False, files={'leftover': '', 'helper.mode': 'asking'})
    try:
        k2.post('restore', {})
        st = lib.wait(lambda: (s := k2.state())['protection']['helper'] == 'asking' and s, 8)
        check(st and st['protection']['leftover'] and st['status'] == 'blocked', 'while restore waits for Windows: asking, and still left over', k2.state())
        lib.tell(k2, '')
        check(until(k2, lambda x: x['status'] == 'off' and not x['protection'].get('leftover'), 10), 'approved: restored', k2.state())
    finally:
        k2.stop()
    (k.dir / 'helper.log').unlink(missing_ok=True)
    k2 = lib.Knet('protect-leftover', env={'KNET_HELPER': BAT}, fresh=False, files={'leftover': '', 'helper.mode': ''})
    try:
        check(on_with(k2, 'browsers', a) and not prot(k2).get('leftover') and lib.heard(k2, 'down'), 'Turn on again in browsers mode: the old block is lifted too', f'{k2.state()} {lib.helper_log(k2)}')
    finally:
        k2.stop()
    (k.dir / 'helper.log').unlink(missing_ok=True)
    k2 = lib.Knet('protect-leftover', env={'KNET_HELPER': BAT}, fresh=False, files={'leftover': ''})
    try:
        (k.dir / 'leftover').unlink()
        check(until(k2, lambda x: x['status'] == 'off' and not x['protection'].get('leftover'), 5), 'the adapter goes by itself: off', k2.state())
    finally:
        k2.stop()
    # A block that was ended a moment before: its adapter is still there when knet starts.
    going = threading.Timer(1.2, lambda: (k.dir / 'leftover').unlink(missing_ok=True))
    going.start()
    k2 = lib.Knet('protect-leftover', env={'KNET_HELPER': BAT}, fresh=False, files={'leftover': ''})
    try:
        st = k2.state()
        check(st['status'] == 'off' and not st['protection'].get('leftover'), 'an adapter that is just going is no block', st)
    finally:
        going.join()
        k2.stop()


# --- R14: the whole PC with this PC as the way out -------------------

def this_laptop(k):
    k.post('connect', {'mode': 'everything', 'server': 'laptop'})
    st = until(k, lambda s: s['status'] == 'on')
    check(st and k.state().get('local') is True, 'R14 mode everything with This PC is allowed', k.state())
    check(lib.heard(k, 'up') and lib.heard(k, 'up')[-1].startswith('heard up local '), 'the helper is told "local"', lib.heard(k, 'up'))
    direct = lib.command_child(k.proc.pid, '--direct')
    check(direct, 'the practice server runs with --direct', lib.children(k.proc.pid))
    a = pair(k, 'a')
    server('a').stop()
    k.post('connect', {'server': a})
    until(k, lambda s: s['status'] == 'blocked')
    check(lib.carried(k) and str(SERVERS['a'].port) in lib.heard(k, 'up')[-1], 'to a dead server from there: blocked, with its host route', lib.heard(k, 'up')[-1])
    check(on_with(k, sid='laptop') and lib.heard(k, 'up')[-1].startswith('heard up local '), 'and back', lib.heard(k, 'up')[-1])
    lib.tell(k, 'slowdown')
    k.post('connect', {'mode': 'browsers'})
    check(lib.wait(lambda: lib.heard(k, 'down'), 10), 'the link is taken down for mode browsers', lib.helper_log(k))
    check(lib.command_child(k.proc.pid, '--direct'), 'until it is down the practice server stays --direct, or its connections go back into knet', lib.children(k.proc.pid))
    until(k, lambda s: s['status'] == 'on')
    lib.tell(k, '')
    check(k.state().get('local') is False and ours() and not lib.carried(k), 'browsers with This PC', k.state())
    lib.wait(lambda: not lib.command_child(k.proc.pid, '--direct'), 8)
    check(lib.command_child(k.proc.pid, ' server ') and not lib.command_child(k.proc.pid, '--direct'), 'the practice server is started again without --direct', lib.children(k.proc.pid))


# --- R16: home network and the browsers --------------------------------------

def home_network(k):
    a = pair(k, 'a')

    def bypass():
        return lib.reg('Internet').get('ProxyOverride')

    k.put('settings', {'lan': 'block'})
    check(on_with(k, sid=a) and bypass() == 'localhost;127.*', 'R16 block: browsers get only localhost past knet', bypass())
    w = Watch()
    k.put('settings', {'lan': 'direct'})
    check(lib.wait(lambda: '192.168.*' in (bypass() or ''), 3), 'set again when the setting changes', bypass())
    server('a').stop()
    until(k, lambda s: s['status'] == 'problem', 20)
    k.put('settings', {'lan': 'block'})
    check(lib.wait(lambda: bypass() == 'localhost;127.*', 3), 'R7 also while the tunnel is down', bypass())
    check(w.end() == 0, 'never another proxy in between')
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet') == BEFORE, 8), 'our own value was never saved as the user\'s', lib.reg('Internet'))


# --- R17: spare addresses ------------------------------------------------------

def spare_addresses(k):
    k.put('settings', {'laptop_addresses': 2})
    check(on_with(k, 'apps', 'laptop') and lib.wait(lambda: k.state()['address']['prefix'] == '2001:db8:77:1::', 5), 'spare addresses held', k.state()['address'])
    lib.tell(k, '2001:db8:88:2::1,2001:db8:88:2::2', 'helper.addresses')
    time.sleep(1.5)
    check(len(lib.heard(k, 'addresses 2')) == 2, 'R17 another list: asked again, once', lib.heard(k, 'addresses'))
    lib.tell(k, ' ', 'helper.addresses')
    check(lib.wait(lambda: len(lib.heard(k, 'addresses 2')) == 3, 5), 'an empty list: asked again', lib.heard(k, 'addresses'))


def spare_addresses_gone(k):
    """With no range on the new network, nothing stays held."""
    k.put('settings', {'laptop_addresses': 2})
    on_with(k, 'apps', 'laptop')
    lib.wait(lambda: k.state()['address']['can_generate'] and k.state()['address']['prefix'], 5)
    lib.tell(k, 'die')
    check(lib.wait(lambda: k.state()['address']['prefix'] == '', 5), 'the helper gone: no address is claimed', k.state()['address'])


# --- T6, T3, I2, N1 -----------------------------------------------------------

def page_facts(k):
    n = k.state().get('changes')
    check(isinstance(n, int), 'the state has "changes"', k.state())
    n = n or 0

    def grew(what):
        nonlocal n
        m = k.state().get('changes', 0)
        check(m > n, f'T6 "changes" grows: {what}', f'{n} {m}')
        n = m

    k.put('settings', {'minutes': 7})
    grew('a setting')
    a = pair(k, 'a')
    grew('a server paired')
    k.post('servers/rename', {'id': a, 'name': 'x'})
    grew('renamed')
    r = k.post('rules', {'kind': 'site', 'match': 'example.com', 'action': 'block'})
    grew('a rule')
    k.post('rules/remove', {'id': r['id']})
    grew('a rule removed')
    k.post('rules/trackers', {'on': False})
    grew('trackers')
    k.post('servers/remove', {'id': a})
    grew('a server removed')
    check(k.get('settings')['server'] == 'free', 'the chosen one is gone: the free servers are next', k.get('settings'))
    check(on_with(k, sid='laptop'), 'on', k.state())
    n = k.state().get('changes', 0)
    time.sleep(7)
    check(k.state().get('changes', -1) == n, 'pings and state polls do not count', f'{n} {k.state().get("changes")}')
    k.post('disconnect')
    lib.wait(lambda: not lib.reg('Internet').get('ProxyServer', '').startswith('127.'), 5)
    st = k.state()
    check(st.get('wanted') is False and st.get('retrying') is False and st.get('trial', 1) is None and st.get('local') is False
          and st['protection'].get('holding') is False and st['protection'].get('leftover') is False and st['protection'].get('part') == 'ready', 'off: the new fields', st)


def refused(k):
    a = pair(k, 'a')
    check(on_with(k, sid=a), 'browsers: on', k.state())
    lib.tell(k, 'refuse')
    k.post('connect', {'mode': 'everything'})
    st = until(k, lambda s: s['status'] == 'problem', 40)
    check(st and ours() and prot(k).get('holding'), 'R3 helper not started while browsers are held: they stay pointed at knet', f'{k.state()} {lib.reg("Internet")}')
    why = k.state()['why']
    check('approve' not in why and 'helper' in why, 'I2 a helper that did not start is not called "not approved"', why)
    check(not k.state().get('retrying'), 'and it is not tried again by itself', k.state())
    count = lib.helper_log(k).count('started')
    time.sleep(4)
    check(lib.helper_log(k).count('started') == count, 'no new question', lib.helper_log(k))
    k.post('disconnect')
    check(lib.wait(lambda: lib.reg('Internet') == BEFORE, 8), 'off puts the proxy back', lib.reg('Internet'))


def wake(k):
    import json
    run = json.loads((k.dir / 'run.json').read_text())
    (k.dir / 'url.txt').unlink()
    s, v = k.raw('POST', '/api/wake', headers={'X-Knet-Wake': run['wake'], 'X-Knet-Key': ''})
    check(s == 200 and v == {}, 'N1 wake answers {} and no code', f'{s} {v}')
    check(lib.wait(lambda: (k.dir / 'url.txt').exists(), 3), 'and the running knet opens the window itself')
    k.sign_in()
    check(k.state()['status'] == 'off', 'that address works')
    for i in range(20):
        k.raw('POST', '/api/wake', headers={'X-Knet-Wake': run['wake']})
    time.sleep(1)
    k.sign_in()
    second = lib.subprocess.run([str(lib.EXE)], env=k.env, creationflags=lib.FLAGS, timeout=20)
    check(second.returncode == 0 and k.proc.poll() is None, 'a second knet.exe wakes it and ends', second.returncode)
    s, v = k.raw('POST', '/api/quit', body='{}')
    k.raw('POST', '/api/wake', headers={'X-Knet-Wake': run['wake']}) if k.proc.poll() is None else None
    check(k.proc.wait(20) == 0, 'a wake while quitting is harmless', k.proc.poll())


# --- quit in every state --------------------------------------------------------

def quits(k):
    k.stop()
    for what in ('held browsers', 'blocked', 'let go', 'trial', 'retrying'):
        lib.reg_clear()
        lib.reg_set('Internet', BEFORE)
        k2 = lib.Knet('protect-quit', env={'KNET_HELPER': BAT})
        try:
            mode = 'browsers' if what in ('held browsers', 'retrying') else 'everything'
            k2.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': mode, 'kill_switch': what != 'let go'})
            k2.call('PUT', 'settings', {'try_first': what == 'trial'})
            a = pair(k2, 'a')
            if what != 'retrying':
                on_with(k2, sid=a)
            if what != 'trial':
                server('a').stop()
                k2.post('connect', {'server': a}) if what == 'retrying' else until(k2, lambda s: s['status'] != 'on', 20)
                time.sleep(3)
            if what == 'let go':
                lib.wait(lambda: not lib.carried(k2), 20)
            kids = lib.children(k2.proc.pid)
            code = k2.stop()
            gone = lib.wait(lambda: not any(lib.alive(p) for p, _ in kids), 5)
            log = lib.helper_log(k2)
            ok = code == 0 and lib.reg('Internet') == BEFORE and not lib.carried(k2) and (not log or log.rstrip().endswith('ended'))
            check(ok and gone is not None, f'quit while {what}: everything is back', f'{code} {lib.reg("Internet")} {log[-200:]}')
        finally:
            k2.stop()


# --- R12, U3: a short gap does not end what is open ----------------------------

def silent_server(k):
    """In build/loop 127.77.0.0/16 plays the internet, so a site on it is far away."""
    k.stop()
    plain, lib.EXE = lib.EXE, lib.BUILD / 'loop' / 'knet.exe'
    server_, k2 = None, None
    site = socket.socket()
    site.bind(('127.77.0.5', 0))
    site.listen()

    def echo():
        try:
            c, _ = site.accept()
            while data := c.recv(100):
                c.sendall(data)
        except OSError:
            pass
    threading.Thread(target=echo, daemon=True).start()
    try:
        server_ = lib.Server('srv-protect-far')
        lib.reg_clear()
        lib.reg_set('Internet', BEFORE)
        k2 = lib.Knet('protect-gap')
        k2.put('settings', {'check_address': False, 'proxy_port': PORT, 'mode': 'apps', 'choice': 'server'})
        a = k2.post('servers/pair', {'code': server_.code})['id']
        on_with(k2, sid=a)
        with socket.create_connection(('127.0.0.1', PORT), 10) as c:
            c.settimeout(10)
            c.sendall(f'CONNECT 127.77.0.5:{site.getsockname()[1]} HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
            reply = c.recv(200)
            c.sendall(b'before')
            check(b' 200' in reply and c.recv(6) == b'before', 'a connection through the tunnel', reply)
            lib.suspend(server_.proc.pid)
            try:
                st = until(k2, lambda s: s['status'] == 'problem', 15)
                time.sleep(1)
            finally:
                lib.suspend(server_.proc.pid, False)
            check(st, 'twelve silent seconds: the tunnel is said to be lost', k2.state())
            try:
                c.sendall(b'after')
                got = c.recv(5)
            except OSError as e:
                got = str(e)
            check(got == b'after', 'U3 the open connection lived through it', got)
        check(until(k2, lambda s: s['status'] == 'on', 40), 'on again', k2.state())
    finally:
        if k2:
            k2.stop()
        if server_:
            server_.stop()
        site.close()
        lib.EXE = plain


SECTIONS = [(silent_server, 'apps', None), (switching_browsers, 'browsers', None), (switching_everything, 'everything', {'try_first': False}), (other_certificate, 'browsers', {'try_first': False}),
            (refused_code_first, 'browsers', None), (port_taken, 'browsers', None), (every_mode, 'browsers', {'try_first': False}),
            (settings_at_once, 'everything', {'try_first': False}), (no_kill_switch, 'everything', {'try_first': False}), (no_kill_switch_other_mode, 'everything', {'try_first': False}), (by_name, 'everything', {'try_first': False}),
            (at_once, 'everything', {'try_first': False}),
            (proxy_changed, 'browsers', None), (helper_dies, 'everything', {'try_first': False}), (trial, 'everything', None), (leftover, 'browsers', None),
            (this_laptop, 'everything', {'try_first': False}), (home_network, 'browsers', None), (spare_addresses, 'apps', None),
            (spare_addresses_gone, 'apps', None), (page_facts, 'browsers', None), (refused, 'browsers', None), (wake, 'browsers', None), (quits, 'browsers', None)]

try:
    for fn, mode, settings in SECTIONS:
        if len(sys.argv) > 1 and fn.__name__ not in sys.argv[1:]:
            continue
        print(f'--- {fn.__name__}', flush=True)
        for s in SERVERS.values():
            if s.proc.poll() is not None:
                s.start()
        k = None
        try:
            k = start(fn.__name__, mode, settings)
            fn(k)
        except Exception as e:
            check(False, f'{fn.__name__} broke off', f'{type(e).__name__}: {e}'[:300])
        finally:
            if k:
                k.stop()
finally:
    for s in SERVERS.values():
        s.stop()
    lib.reg_clear()
lib.done()
