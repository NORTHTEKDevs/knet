# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The whole chain with nothing left out but the internet: knet, its practice server, the
real `knet tunnel` and VPN services that speak WireGuard and OpenVPN (test/vpnd): files of
one's own, and the free servers with their lists. A site sees which one was used by its
exit address.

    python -u test/app/chain_test.py [wireguard] [free] [login] [ended]
"""
import hashlib
import http.client
import os
import sys
import time

import lib

# in this build 127.77.x plays the internet
lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
# the stand-in VPN servers of test/vpnd live on 127.77.x
os.environ['KNET_TEST_NET'] = '77'
import world
from world import NET
from world import SITE, fetch

sys.path.insert(0, str(lib.ROOT / 'test' / 'vpnd'))
from vpnd import Free, Vpnd

check, wait = lib.check, lib.wait
ONE, TWO, OFFICE = NET + '.203.1', NET + '.204.1', NET + '.205.1'
# where the free ones leave from: Paris, Amsterdam, Miami, and a volunteer in Japan
EXITS = {'FR': NET + '.201.1', 'NL': NET + '.201.2', 'US': NET + '.201.3', 'JP': NET + '.202.1'}
BEFORE = {'ProxyEnable': 0, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
NAMES = {'shop.example': SITE}
started = []


def knet(name, **more):
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    k = lib.Knet(name, env={'KNET_HELPER': lib.fake_helper(), 'KNET_REGION': 'US'}, **more)
    started.append(k)
    k.proxy = lib.free_port()
    k.put('settings', {'check_address': False, 'proxy_port': k.proxy, 'mode': 'browsers', 'try_first': False})
    return k


def says(k):
    s = k.state()
    return s['status'], s['why'], s['server']['name']


def on(k, server, seconds=20):
    return wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] == server['id'] and s, seconds)


def ask(k, method, path, body=None):
    """Through the proxy of knet: (seconds, the answer's body)."""
    began = time.time()
    c = http.client.HTTPConnection('127.0.0.1', k.proxy, timeout=60)
    c.request(method, f'http://{SITE}:{world.web.server_port}{path}', body)
    d = c.getresponse().read()
    c.close()
    return time.time() - began, d


def whole(k, down, up):
    """That many bytes each way, every one of them."""
    t, d = ask(k, 'GET', f'/bytes/{down}')
    check(hashlib.sha256(d).digest() == hashlib.sha256(world.pattern(down)).digest(), f'{down // 10**6} MB down, every byte ({down / t / 1e6:.0f} MB/s)', len(d))
    body = world.pattern(up)
    t, d = ask(k, 'POST', '/up', body)
    check(d.decode() == hashlib.sha256(body).hexdigest(), f'{up // 10**6} MB up, every byte ({up / t / 1e6:.0f} MB/s)', d)


def tunnel(k):
    """The process id of the real tunnel."""
    return lib.command_child(k.proc.pid, ' tunnel')


def off(k):
    pid = tunnel(k)
    k.post('disconnect')
    check(pid and k.until('off', 10) and wait(lambda: not lib.alive(pid), 5) and lib.reg('Internet') == BEFORE, 'off: the tunnel has ended, Windows is as it was')
    check(k.stop() == 0, 'quit')


def wireguard():
    with Vpnd.wg(exit=ONE, names=NAMES) as one, Vpnd.wg(exit=TWO, names=NAMES) as two:
        k = knet('chain')
        a = k.post('servers/way', {'text': one.conf(), 'name': 'One'})
        b = k.post('servers/way', {'text': two.conf(), 'name': 'Two'})

        # --- press, and bytes through ---------------------------------------------------
        began = time.time()
        k.post('connect', {'server': a['id']})
        check(on(k, a), f'on after {time.time() - began:.1f} s', says(k))
        check(lib.reg('Internet').get('ProxyEnable') == 1 and lib.helper_log(k) == '', 'the browsers go through knet, Windows was asked nothing')
        check(fetch(k) == ONE, 'a site sees the exit of the VPN service', fetch(k))
        n = len(world.asked)
        check(fetch(k, 'shop.example') == ONE and 'shop.example' in str(one.facts()['names']) and not world.asked[n:], 'its name is asked inside the tunnel and nowhere else', world.asked[n:])
        whole(k, 30_000_000, 10_000_000)
        check(wait(lambda: k.state()['latency_ms'] is not None, 12), 'how far it is', k.state()['latency_ms'])
        check(k.state()['traffic']['down'] > 30_000_000, 'the traffic is counted', k.state()['traffic'])

        # --- the server goes silent, and comes back ----------------------------------------
        k.put('settings', {'auto_next': False})
        ham = world.Hammer(k)
        s = world.Stream(k)
        check(wait(lambda: s.bytes > 0, 5), 'a download is open')
        one.trouble(silent=True)
        began = time.time()
        st = wait(lambda: (x := k.state())['status'] != 'on' and x, 25)
        check(st and st['why'].startswith('One stopped answering.'), f'the server goes silent: noticed after {time.time() - began:.0f} s', says(k))
        time.sleep(3)
        check(k.state()['status'] != 'on' and fetch(k, limit=4) is None, 'nothing goes around the tunnel')
        check(lib.reg('Internet').get('ProxyEnable') == 1, 'the browsers still point at knet')
        one.calm()
        began = time.time()
        check(on(k, a, 30) and wait(lambda: fetch(k) == ONE, 5), f'it answers again: back by itself after {time.time() - began:.1f} s', says(k))

        # a server that has started again knows nobody any more
        one.forget()
        began = time.time()
        check(wait(lambda: fetch(k, limit=5) == ONE, 25), f'the server started again: works again after {time.time() - began:.0f} s', says(k))

        # the tunnel's process is ended
        pid = tunnel(k)
        lib.subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, creationflags=lib.FLAGS)
        began = time.time()
        check(pid and wait(lambda: tunnel(k) not in (None, pid), 10) and on(k, a) and fetch(k) == ONE, f'its process was ended: back after {time.time() - began:.1f} s', says(k))

        # --- the next one -------------------------------------------------------------------
        k.put('settings', {'auto_next': True})
        one.trouble(silent=True)
        began = time.time()
        # twice the time it takes: on a busy PC the second one may be tried again
        check(on(k, b, 80) and wait(lambda: fetch(k) == TWO, 5), f'silent again, with another one in the list: there after {time.time() - began:.0f} s', says(k))
        got = ham.stop()
        check({r for _, r in got} <= {ONE, TWO, None}, f'{len(got)} connections meanwhile: from the VPN service, or none', {r for _, r in got})
        off(k)


def free():
    """The free servers with OpenVPN servers like theirs behind them, from the list on."""
    folder = lib.BUILD / 'chain-free'
    lib.shutil.rmtree(folder, ignore_errors=True)

    def there(land, seconds=20):
        return wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] == land and s, seconds)

    with Free(folder, riseup=['Paris', 'Amsterdam', 'Miami'], vpngate=['JP'], names=NAMES) as far:
        k = knet('chain-free', fresh=False, server=None)
        began = time.time()
        k.post('connect')
        st = k.until('on', 20)
        land = st and st['server']['country']
        check(land in ('FR', 'NL') and st['server']['by'] == 'riseup', f'one press: on after {time.time() - began:.1f} s, abroad', says(k))
        check(fetch(k) == EXITS.get(land), 'a site sees that server', (fetch(k), land))
        n = len(world.asked)
        gate = far.riseup[0 if land == 'FR' else 1]
        check(fetch(k, 'shop.example') == EXITS.get(land) and 'shop.example' in str(gate.facts()['names']) and not world.asked[n:], 'its name is asked inside the tunnel and nowhere else', world.asked[n:])
        whole(k, 10_000_000, 5_000_000)
        ham = world.Hammer(k)
        for land in ('NL', 'US'):
            began = time.time()
            k.post('connect', {'country': land})
            check(there(land) and wait(lambda: fetch(k) == EXITS[land], 5), f'{land} after {time.time() - began:.1f} s', says(k))
        # it still lets everybody in and answers for names, but passes nothing on any more
        far.riseup[2].passes(False, SITE)
        began = time.time()
        st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] not in ('US', '') and s, 60)
        check(st and st['why'].startswith('No free server in the United States answers right now, so you leave from ') and wait(lambda: fetch(k) == EXITS[st['server']['country']], 5),
              f'it lets nothing through any more: from another country after {time.time() - began:.0f} s, and it says so', says(k))
        check(any('Miami lets nothing through any more' in e['text'] for e in k.get('events?after=0')), 'with an event', [e['text'] for e in k.get('events?after=0')][-6:])
        k.post('connect', {'country': 'US'})
        st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] not in ('US', '') and s, 40)
        check(st and st['why'].startswith('No free server in the United States answers right now, so you leave from '), 'asked for by name: never on with it', says(k))
        far.riseup[2].passes(True, SITE)
        k.post('connect', {'country': 'NL'})
        check(there('NL') and wait(lambda: fetch(k) == EXITS['NL'], 5), 'NL again', says(k))
        # the only one there goes silent: another country, and it says so
        far.riseup[1].trouble(silent=True)
        began = time.time()
        st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] not in ('NL', '') and s, 60)
        check(st and st['why'].startswith('No free server in the Netherlands answers right now, so you leave from ') and wait(lambda: fetch(k) == EXITS[st['server']['country']], 5),
              f'none left in the Netherlands: from another country after {time.time() - began:.0f} s, and it says so', says(k))
        got = ham.stop()
        check({r for _, r in got} <= {EXITS['FR'], EXITS['NL'], EXITS['US'], None}, f'{len(got)} connections meanwhile: from one of the servers, or none', {r for _, r in got})
        # a volunteer: only after yes; names go to 1.1.1.1 and 9.9.9.9 there, which is our name server
        code, v = k.call('POST', 'connect', {'country': 'JP'})
        check(code == 400 and 'volunteers' in v['error'], 'a volunteer is not used before the user said so', v)
        for server in ('1.1.1.1:853', '9.9.9.9:853'):
            far.vpngate[0].map(server, world.NAMES + ':853')
        k.put('settings', {'volunteers': True})
        k.post('connect', {'country': 'JP'})
        n = len(world.asked)
        check(there('JP', 30) and fetch(k) == EXITS['JP'], 'Japan, through a volunteer', says(k))
        check(wait(lambda: fetch(k, 'shop.example') == EXITS['JP'], 15) and {x[1:] for x in world.asked[n:]} == {(EXITS['JP'], 'shop.example', 'tls')} and 'shop.example' not in str(far.vpngate[0].facts()['names']),
              'names are not asked at their name server but over TLS, through them', world.asked[n:])
        off(k)


def login():
    """A file of the user's that wants a user name and a password."""
    with Vpnd.ovpn(proto='tcp', user='ann:open sesame', exit=OFFICE, names=NAMES) as office:
        k = knet('chain-login')
        code, v = k.call('POST', 'servers/way', {'text': office.conf(), 'name': 'Office'})
        check(code == 400 and v.get('needs') == 'login', 'the page is told to ask for the login', v)
        a = k.post('servers/way', {'text': office.conf(), 'name': 'Office', 'user': 'ann', 'pass': 'wrong'})
        k.post('connect', {'server': a['id']})
        st = k.until('problem', 20)
        check(st and st['why'] == 'The server refused the user name or password. Check both, then choose the same file again on the Servers page.' and not st['retrying'], 'a wrong password: said, and not tried again', says(k))
        k.post('servers/way', {'text': office.conf(), 'user': 'ann', 'pass': 'open sesame'})
        check(on(k, a) and fetch(k) == OFFICE and fetch(k, 'shop.example') == OFFICE, 'the right one: on by itself', says(k))
        whole(k, 5_000_000, 2_000_000)
        off(k)


def ended():
    """knet itself is ended hard in the middle of a download. What it had started ends by itself and in
    good order: Windows writes no crash report, and the setting for the browsers is back."""
    with Vpnd.ovpn(exit=OFFICE, names=NAMES) as office:
        for again in range(3):
            k = knet('chain-ended')
            a = k.post('servers/way', {'text': office.conf(), 'name': 'Office'})
            k.post('connect', {'server': a['id']})
            check(on(k, a) and fetch(k) == OFFICE, 'on', says(k))
            s = world.Stream(k)
            check(wait(lambda: s.bytes > 0, 5), 'a download is open')
            left = lib.Left([p for p, _ in lib.children(k.proc.pid)])
            k.proc.kill()
            k.proc.wait(5)
            codes = left.codes(15)
            check(len(codes) >= 3 and set(codes.values()) == {0}, f'ended hard: its {len(codes)} other processes end by themselves, none with a crash', codes)
            check(wait(lambda: lib.reg('Internet') == BEFORE, 5), 'and the browsers go the normal way again', lib.reg('Internet'))


chosen = sys.argv[1:]
try:
    for part in (wireguard, free, login, ended):
        if not chosen or part.__name__ in chosen:
            print('---', part.__name__, flush=True)
            part()
finally:
    for k in started:
        k.stop()
    lib.reg_clear()
home = world.from_home()
check(world.came and not home, f'of {len(world.came)} requests at the site and {len(world.asked)} names not one came from home', home[:5])
lib.done()
