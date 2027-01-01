# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Servers of other VPN services: their WireGuard and OpenVPN files, the login some of
them need, where the key is kept, going out through them, and the next one when one
does not answer. The tunnel's process is a stand-in (fake_tunnel.py), the internet is
world.py. What counts most is at the end: no site ever saw home.

    python -u test/app/ways_test.py [part ...]
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.request

import lib

# in this build 127.77.x plays the internet
lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
import world
from world import NET
from world import NAMES, SITE, behave, fetch, running, tunnels

check, wait = lib.check, lib.wait
BEFORE = {'ProxyEnable': 0, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
started = []
# what must never be readable anywhere: the keys, user names and passwords
SECRETS = []
KEYS, CERTS = {}, {}
# a server is seen at the sites with its own address
NL, JP, CH, NEAR, FAR = NET + '.40.1', NET + '.40.2', NET + '.40.3', NET + '.40.4', '198.51.100.7'
USER, PASSWORD = 'account-7731', 'p"\\{x} \u00e4\u20ac:7'
WRONG = 'The server does not accept the user name or the password.'


def secret(host):
    if host not in KEYS:
        KEYS[host] = base64.b64encode(os.urandom(32)).decode()
        SECRETS.append(KEYS[host])
    return KEYS[host]


def wire(host, more='', port=51820):
    """A WireGuard file."""
    return f'''[Interface]
# Key for a free account
PrivateKey = {secret(host)}
Address = 10.2.0.2/32
DNS = {NAMES}
{more}
[Peer]
PublicKey = {base64.b64encode(b"p" * 32).decode()}
AllowedIPs = 0.0.0.0/0
Endpoint = {host}:{port}
'''


def pair():
    """A key and its certificate: the reader looks whether they belong together."""
    out = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '900', '-subj', '/CN=test', '-keyout', '-', '-out', '-'],
                         capture_output=True, text=True, creationflags=lib.FLAGS, env={**os.environ, 'MSYS_NO_PATHCONV': '1'}).stdout.replace('\r', '')
    at = out.index('-----BEGIN CERTIFICATE')
    return out[:at], out[at:]


def ovpn(host, more='', port=1194, login=False):
    """An OpenVPN file."""
    if host + 'o' not in KEYS:
        KEYS[host + 'o'], CERTS[host] = pair()
        SECRETS.append(KEYS[host + 'o'].split('\n')[1])
    return f'''# made by a test
client
dev tun
proto udp
remote {host} {port}
{"auth-user-pass" if login else ""}
cipher AES-256-GCM
{more}
<ca>
{CERTS[host]}</ca>
<cert>
{CERTS[host]}</cert>
<key>
{KEYS[host + 'o']}</key>
'''


def knet(name, fresh=True, **more):
    """A new knet with this PC chosen, nothing to check and the free servers at hand."""
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    folder = lib.BUILD / name
    if fresh:
        lib.shutil.rmtree(folder, ignore_errors=True)
    world.lists(folder / 'free')
    k = lib.Knet(name, env={'KNET_TUNNEL': world.TUNNEL, 'KNET_HELPER': lib.fake_helper()}, fresh=False, **more)
    if fresh:
        k.put('settings', {'server': 'laptop', 'check_address': False, 'proxy_port': lib.free_port(), 'mode': 'apps', 'try_first': False})
    k.proxy = k.get('settings')['proxy_port']
    started.append(k)
    return k


def add(k, text, name='', **more):
    return k.post('servers/way', {'text': text, 'name': name, **more})


def refused(k, **body):
    s, v = k.call('POST', 'servers/way', body)
    return s == 400 and v


def on(k, server, seconds=20):
    """On through this one: the state, or None."""
    return wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] == server['id'] and s, seconds)


def page(k):
    """All the page is told."""
    return json.dumps([k.get('servers'), k.state(), k.get('settings'), lib.texts(k)], ensure_ascii=False)


def says(k):
    s = k.state()
    return s['status'], s['why'], s['server']['name']


def off(k):
    k.post('disconnect')
    return k.until('off', 10) and wait(lambda: not running(k), 5)


def kept(k):
    try:
        return {f.name: f.read_bytes() for f in (k.dir / 'ways').iterdir()}
    except FileNotFoundError:
        return {}


# --- adding -----------------------------------------------------------------------

def adding():
    k = knet('ways1')
    s, v = k.call('POST', 'servers/fastest', {})
    check(s == 400 and v['error'] == 'Add a country first.', 'without a file there is no fastest one', v)
    for what, body in (('nothing', {}), ('no file', {'text': 'hello'}), ('a cut one', {'text': wire(FAR)[:90]}),
                       ('a picture', {'text': '\x89PNG\r\n' + 'x' * 500}), ('a name with a break', {'text': wire(FAR), 'name': 'a\nb'}),
                       ('an OpenVPN file without a server', {'text': ovpn(FAR).replace('remote ', '# ')}), ('one for a whole network', {'text': ovpn(FAR).replace('dev tun', 'dev tap')}),
                       ('one that is far too long', {'text': wire(FAR, 'AllowedIPs = 10.0.0.0/8\n' * 1800)})):
        v = refused(k, **body)
        check(v and v['error'].endswith('.') and len(v['error']) < 200 and 'needs' not in v, f'{what} is refused with a sentence', v)
    check([x['id'] for x in k.get('servers')] == ['free', 'laptop'] and not kept(k), 'and nothing was added', k.get('servers'))
    nl = add(k, wire(NL, 'PostUp = calc.exe').replace('\n', '\r\n'), 'Netherlands')
    check(nl['kind'] == 'way' and nl['name'] == 'Netherlands' and nl['host'] == NL and nl['port'] == 51820 and nl['chosen'], 'added, and chosen because there was none', nl)
    ch = add(k, ovpn(CH), 'Switzerland')
    check(ch['kind'] == 'way' and ch['host'] == CH and ch['port'] == 1194 and not ch['chosen'], 'an OpenVPN file', ch)
    jp = add(k, wire(JP), 'Japan')
    # the page sends a name that is not taken yet
    again = add(k, wire(JP), 'Japan 2')
    check(again['id'] == jp['id'] and again['name'] == 'Japan' and len(k.get('servers')) == 5, 'the same server again renews it and keeps its name', again)
    check(add(k, wire(JP, port=443))['id'] != jp['id'] and add(k, ovpn(JP, port=51820))['id'] != jp['id'], 'another port or the other kind is another server')
    # full: 16 besides the two that are always there
    while len(k.get('servers')) < 18:
        add(k, wire(f'{NET}.41.{len(k.get("servers"))}'))
    v = refused(k, text=wire(NET + '.41.99'))
    check(v and '16' in v['error'] and len(kept(k)) == 16, 'the 17th is refused', v)

    # where the keys are
    files = kept(k)
    check(sorted(files) == sorted(x['id'] for x in k.get('servers') if x['kind'] == 'way'), 'one file for each', files.keys())
    everything = b''.join(files.values()) + b''.join(f.read_bytes() for f in k.dir.iterdir() if f.is_file())
    shown = page(k)
    check(not any(x.encode() in everything or x in shown for x in SECRETS) and b'PrivateKey' not in everything, 'no key can be read in any file, nor on the page')
    k.post('servers/remove', {'id': jp['id']})
    check(jp['id'] not in kept(k) and len(kept(k)) == 15, 'removed: its file is gone too')
    k.post('servers/rename', {'id': nl['id'], 'name': 'Holland'})
    check([x['name'] for x in k.get('servers') if x['id'] == nl['id']] == ['Holland'], 'renamed')
    k.put('settings', {'server': 'free'})
    check(not add(k, wire(NET + '.41.99'), 'One more')['chosen'], 'with the free servers chosen a new file does not take their place')
    k.stop()


# --- user name and password ----------------------------------------------------------

def login():
    k = knet('ways2')
    text = ovpn(CH, login=True)
    for what, more in (('nothing', {}), ('only the user', {'user': USER}), ('only the password', {'pass': PASSWORD})):
        v = refused(k, text=text, name='Office', **more)
        check(v and v.get('needs') == 'login' and v['error'].endswith('.'), f'{what} given: the page is told to ask', v)
    check(len(k.get('servers')) == 2 and not kept(k), 'and nothing was added')
    SECRETS.append(PASSWORD)
    way = add(k, text, 'Office', user=USER, **{'pass': 'wrong'})
    behave(k, a40_3='refuse ' + WRONG)
    k.post('connect', {'server': way['id']})
    st = wait(lambda: (s := k.state())['status'] == 'problem' and s, 10)
    check(st and st['why'] == WRONG and not st['retrying'], 'a wrong password: said, and not tried again and again', st)
    time.sleep(3)
    check(len(tunnels(k, 'start')) == 1 and not running(k), 'really not', tunnels(k, 'start')[1:])
    # the right one: the same file again, and it goes on by itself
    behave(k)
    add(k, text, user=USER, **{'pass': PASSWORD})
    check(on(k, way) and fetch(k) == CH, 'with the right one it goes on by itself', says(k))
    t = tunnels(k, 'start')[-1]
    check((t['kind'], t['user'], t['password']) == (2, USER, PASSWORD) and KEYS[CH + 'o'] in t['conf'], 'the tunnel gets the file, the user and the password', (t['kind'], t['user']))
    raw = b''.join(kept(k).values()) + (k.dir / 'config.json').read_bytes()
    shown = page(k)
    check(all(x.encode() not in raw and x not in shown for x in (USER, PASSWORD)), 'neither can be read in a file or on the page')
    check(lib.command_child(k.proc.pid, 'relay.exe') and not lib.command_child(k.proc.pid, USER), 'nor in a command line')
    # a file that needs none takes no login along
    plain = add(k, ovpn(JP), 'Plain', user=USER, **{'pass': PASSWORD})
    k.post('connect', {'server': plain['id']})
    check(on(k, plain) and (tunnels(k, 'start')[-1]['user'], tunnels(k, 'start')[-1]['password']) == ('', ''), 'a file without a login gets none')
    k.stop()


# --- going out ---------------------------------------------------------------------------

def use():
    k = knet('ways3')
    nl = add(k, wire(NL, 'PostUp = calc.exe').replace('\n', '\r\n'), 'Netherlands')
    ch = add(k, ovpn(CH), 'Switzerland')
    began = time.time()
    k.post('connect', {'server': nl['id']})
    st = on(k, nl)
    check(st, f'on through the Netherlands ({time.time() - began:.1f} s)', says(k))
    t = tunnels(k, 'start')[-1]
    check(t['kind'] == 1 and KEYS[NL] in t['conf'] and 'PostUp' not in t['conf'] and '#' not in t['conf'] and t['names'] == 0, 'the tunnel gets the file, without its commands')
    check(st and st['server']['kind'] == 'way' and st['server']['country'] == '' and st['server']['by'] == '' and not st['address']['can_generate'] and not st['address']['can_move'], 'the state', st)
    check(lib.helper_log(k) == '', 'Windows was asked nothing')
    n = len(world.asked)
    check(fetch(k) == NL and fetch(k, 'shop.example') == NL, 'a site is reached from the address of the server', world.came[-2:])
    check(any(x[2] == 'shop.example' for x in world.asked[n:]) and all(x[1] == NL for x in world.asked[n:]), 'its name was asked there too', world.asked[n:])
    n = len(world.asked)
    fetch(k, 'dns.google')
    check(any(x[2] == 'dns.google' for x in world.asked[n:]) and all(x[1] == NL for x in world.asked[n:]), 'a name Windows knows is asked there and nowhere else', world.asked[n:])
    check(wait(lambda: k.state()['latency_ms'] == 42, 8), 'how far it is comes from the tunnel', k.state()['latency_ms'])
    s, v = k.call('POST', 'address/new', {})
    check(s == 400 and v['error'].startswith('This server has one address.') and on(k, nl), 'another address cannot be had', v)

    # tests of servers
    far, near = add(k, wire(FAR), 'Far'), add(k, wire(NEAR), 'Near')
    t = k.post('servers/test', {'id': nl['id']})
    check(t['ok'] and t['latency_ms'] == 42, 'test: the one in use', t)
    t = k.post('servers/test', {'id': far['id']})
    check(not t['ok'] and 'Turn knet on' in t['says'], 'test: one that does not answer', t)
    t = k.post('servers/test', {'id': near['id']})
    check(t['ok'] and 'It answered' in t['says'], 'test: one that answers', t)
    t = k.post('servers/fastest', {})
    check(t['id'] != far['id'] and not (t['chosen'] and t['id'] != nl['id']) and on(k, nl), 'the fastest is named, and nothing changes', t)

    # from one to the other, to the free servers and back; what is open ends
    s = world.Stream(k)
    wait(lambda: s.bytes, 5)
    k.post('connect', {'server': ch['id']})
    check(on(k, ch) and fetch(k) == CH and tunnels(k, 'start')[-1]['kind'] == 2, 'to Switzerland while on', says(k))
    check(wait(lambda: s.over, 5), 'what was open has ended')
    k.post('connect', {'server': 'free'})
    check(wait(lambda: (x := k.state())['status'] == 'on' and x['server']['id'] == 'free', 20) and fetch(k) in (NET + '.33.1', NET + '.33.2', NET + '.33.3'), 'to the free servers', says(k))
    k.post('connect', {'server': nl['id']})
    check(on(k, nl) and fetch(k) == NL, 'and back', says(k))

    # the file in use, given again: the new one is used from now on
    before = len(tunnels(k, 'start'))
    add(k, wire(NL, 'MTU = 1300'))
    check(wait(lambda: len(tunnels(k, 'start')) == before + 1, 10) and on(k, nl) and 'MTU = 1300' in tunnels(k, 'start')[-1]['conf'], 'a new file for the one in use is used at once', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once')

    # the other modes
    k.put('settings', {'mode': 'browsers'})
    check(wait(lambda: on(k, nl) and lib.reg('Internet')['ProxyEnable'] == 1, 10) and fetch(k) == NL, 'mode browsers', says(k))
    k.post('connect', {'server': 'laptop'})
    check(wait(lambda: (x := k.state())['status'] == 'on' and x['server']['id'] == 'laptop', 20) and wait(lambda: not running(k), 5), 'to this PC: the tunnel is gone', says(k))
    k.post('connect', {'server': nl['id']})
    check(on(k, nl), 'and back')
    check(off(k), 'off: nothing runs any more', running(k))
    k.stop()


# --- one that does not answer ------------------------------------------------------------------

def another():
    k = knet('ways4')
    nl, jp, ch = add(k, wire(NL), 'Netherlands'), add(k, wire(JP), 'Japan'), add(k, ovpn(CH), 'Switzerland')
    k.post('connect', {'server': jp['id']})
    check(on(k, jp), 'on through Japan', says(k))
    ham = world.Hammer(k)
    behave(k, a40_2='gone')
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] != jp['id'] and s, 40)
    check(st and fetch(k) in (NL, CH), 'one that stops answering: the next one by itself', says(k))
    ev = lib.texts(k)
    check(any(e.startswith('Japan did not answer. knet tries ') for e in ev), 'with an event', ev[-3:])
    k.post('connect', {'server': jp['id']})
    began = time.time()
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] != jp['id'] and s, 40)
    took = time.time() - began
    check(st and lib.within(took, 25), f'one that does not answer at first is skipped ({took:.0f} s)', says(k))
    behave(k, a40_1='refuse ' + WRONG)
    k.post('connect', {'server': nl['id']})
    check(wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] != nl['id'], 20), 'one that says no is skipped as well', says(k))
    ev = lib.texts(k)
    check(any(e.startswith(WRONG + ' knet tries ') and e.endswith(' instead of Netherlands now.') for e in ev), 'and the event says why', ev[-3:])

    # nothing answers: no site is reached any other way, and no free server is used either
    behave(k, all='gone')
    check(wait(lambda: k.state()['status'] != 'on', 12), 'nobody answers')
    n = len(world.came)
    check(fetch(k) is None and all(x[1] not in (world.HOME,) for x in world.came[n:]), 'nothing goes around the tunnel', world.came[n:])
    check(k.state()['wanted'] and k.state()['why'], 'and it keeps trying', says(k))
    behave(k)
    check(k.until('on', 60), 'back by itself', says(k))
    got = ham.stop()
    check(set(r for _, r in got) <= {NL, JP, CH, None}, f'{len(got)} connections meanwhile: from one of the three, or none', set(r for _, r in got))
    check({t['server'] for t in tunnels(k, 'start')} == {NL, JP, CH}, 'a free server never took their place')

    # the setting
    k.put('settings', {'auto_next': False})
    k.post('connect', {'server': jp['id']})
    check(on(k, jp), 'on')
    n = len(tunnels(k, 'start'))
    behave(k, a40_2='gone')
    check(wait(lambda: k.state()['status'] != 'on', 12), 'gone')
    time.sleep(16)
    s = k.state()
    check(s['server']['id'] == jp['id'] and s['status'] != 'on' and 'Japan did not answer' in s['why'] + k.state()['why'], 'with the setting off knet stays with the chosen one', says(k))
    check({t['server'] for t in tunnels(k, 'start')[n:]} <= {JP}, 'and tries no other')
    behave(k)
    check(on(k, jp, 40), 'back when it answers', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once')
    k.stop()


# --- one that lets knet in and passes nothing on ----------------------------------------------------

def nothing():
    k = knet('ways8')
    k.put('settings', {'auto_next': False})
    nl, jp = add(k, wire(NL), 'Netherlands'), add(k, ovpn(JP), 'Japan')
    ham = world.Hammer(k)
    behave(k, a40_1='lame')
    k.post('connect', {'server': nl['id']})
    why = 'Netherlands lets knet in, but nothing gets through it.'
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['why'] and s, 10)
    check(st and st['why'] == why and st['server']['id'] == nl['id'], 'the user\'s own server lets nothing through: on, and it says so', says(k))
    n = len(world.came)
    check(fetch(k) is None and len(world.came) == n and lib.texts(k).count(why) == 1, 'no site is reached, and one event', world.came[n:])
    time.sleep(3)
    check(len(tunnels(k, 'start')) == 1 and k.state()['status'] == 'on', 'it stays with it', tunnels(k, 'start')[1:])
    behave(k)
    check(wait(lambda: on(k, nl) and k.state()['why'] == '' and fetch(k) == NL, 8), 'it works again: nothing is said any more', says(k))
    check(lib.texts(k)[-1] == 'Sites answer through Netherlands again.', 'with an event', lib.texts(k)[-2:])

    # with "another one": the next, and no turns for ever when both are like that
    k.put('settings', {'auto_next': True})
    behave(k, a40_1='lame')
    check(on(k, jp, 15) and fetch(k) == JP, 'with "another one" on: the next one', says(k))
    check(why + ' knet tries Japan now.' in lib.texts(k), 'with an event', lib.texts(k)[-4:])
    n = len(tunnels(k, 'start'))
    behave(k, all='lame')
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['why'] and s, 10)
    check(st and st['server']['id'] == jp['id'] and st['why'] == 'Japan lets knet in, but nothing gets through it.', 'both let nothing through: it stays', says(k))
    time.sleep(5)
    check(len(tunnels(k, 'start')) == n and k.state()['server']['id'] == jp['id'], 'and does not go to and fro', [x['server'] for x in tunnels(k, 'start')[n:]])
    behave(k)
    k.post('connect', {'server': nl['id']})
    check(on(k, nl) and fetch(k) == NL and k.state()['why'] == '', 'the user chooses the first one: at once', says(k))
    got = ham.stop()
    check(set(r for _, r in got) <= {NL, JP, None}, f'{len(got)} connections meanwhile: from one of the two, or none', set(r for _, r in got))
    check(world.most_at_once(k) == 1, 'never two tunnels at once')
    k.stop()


# --- a wrong password, with more than one file ------------------------------------------------------

def wrong():
    """Too many wrong logins can lock the account."""
    k = knet('ways7')
    def file(host, name, password='wrong'):
        return add(k, ovpn(host, login=True), name, user=USER, **{'pass': password})
    def noes():
        return [t['server'] for t in tunnels(k, 'refused')]
    nl, jp = file(NL, 'Netherlands'), file(JP, 'Japan')
    behave(k, all='refuse ' + WRONG)
    k.post('connect', {'server': nl['id']})
    st = wait(lambda: (s := k.state())['status'] == 'problem' and not s['retrying'] and s, 15)
    check(st and st['why'] == WRONG, 'both files are refused: it says so and gives up', says(k))
    time.sleep(4)
    check(sorted(noes()) == [NL, JP], 'each one was asked once', noes()[:20])
    k.post('connect', {'server': nl['id']})
    wait(lambda: len(noes()) >= 4, 10)
    time.sleep(3)
    check(sorted(noes()) == [NL, NL, JP, JP] and not k.state()['retrying'], 'the user presses again: once more each', noes()[:20])

    # one of them is only silent: that one is tried again, the refused one is not
    behave(k, all='dead', a40_1='refuse ' + WRONG)
    k.post('connect', {'server': nl['id']})
    check(wait(lambda: len(noes()) == 5, 10) and wait(lambda: k.state()['server']['id'] == jp['id'], 5), 'on to the silent one', says(k))
    n = len(tunnels(k, 'start'))
    time.sleep(20)
    check(len(noes()) == 5 and k.state()['server']['id'] == jp['id'] and k.state()['retrying'], 'knet stays with it and does not go back to the refused one', (noes(), says(k)))
    behave(k, a40_1='refuse ' + WRONG)
    check(on(k, jp, 40) and fetch(k) == JP, 'and it comes up', says(k))
    # given again with the right password, the other one counts again
    behave(k)
    file(NL, '', PASSWORD)
    behave(k, a40_2='gone')
    check(on(k, nl, 40) and fetch(k) == NL, 'the refused one, given again, is used again', says(k))

    # both have worked, and then the password is changed at the service
    behave(k, all='refuse ' + WRONG)
    n = len(noes())
    wait(lambda: len(noes()) > n, 20)
    time.sleep(12)
    check(2 <= len(noes()) - n <= 6 and k.state()['retrying'], 'refused after they had worked: a few tries with pauses', (noes()[n:], says(k)))
    check(len(lib.texts(k)) < 60, 'and the events stay readable', len(lib.texts(k)))
    k.put('settings', {'auto_next': False})
    behave(k)
    k.post('connect', {'server': nl['id']})
    check(on(k, nl), 'on again', says(k))
    behave(k, all='refuse ' + WRONG)
    n = len(noes())
    # the no while it was on may come on top of the three; on a busy PC the pauses get longer
    wait(lambda: len(noes()) >= n + 3, 30)
    wait(lambda: len(noes()) >= n + 4, 12)
    m = len(noes())
    time.sleep(20)
    s = k.state()
    check(len(noes()) == m <= n + 4 and s['why'] == WRONG and s['retrying'], 'a single one: three times, then only every five minutes', (noes()[n:], says(k)))
    behave(k)
    k.post('connect', {'server': nl['id']})
    check(on(k, nl, 10), 'the user presses: at once', says(k))
    k.stop()


# --- a new start, a file that is gone, one that is removed -----------------------------------------

def later():
    k = knet('ways5')
    nl, ch = add(k, wire(NL), 'Netherlands'), add(k, ovpn(CH, login=True), 'Switzerland', user=USER, **{'pass': PASSWORD})
    k.put('settings', {'connect_on_start': True})
    k.post('connect', {'server': ch['id']})
    check(on(k, ch), 'on')
    pid = tunnels(k, 'start')[-1]['pid']
    check(k.stop() == 0 and not lib.alive(pid), 'quit: the tunnel is gone')
    k = knet('ways5', fresh=False)
    rows = {s['id']: s for s in k.get('servers')}
    check(rows.get(ch['id'], {}).get('kind') == 'way' and rows[ch['id']]['port'] == 1194 and rows[ch['id']]['chosen'] and rows[nl['id']]['port'] == 51820, 'still there after a new start', rows)
    check(on(k, ch) and fetch(k) == CH and tunnels(k, 'start')[-1]['password'] == PASSWORD, 'on by itself, with user and password', says(k))
    # a hard end: nothing stays behind
    pid = tunnels(k, 'start')[-1]['pid']
    k.proc.kill()
    k.proc.wait()
    check(wait(lambda: not lib.alive(pid), 5), 'a hard end takes the tunnel along')
    # the file cannot be read any more
    (k.dir / 'ways' / ch['id']).write_bytes(b'nonsense')
    k = knet('ways5', fresh=False)
    n = len(tunnels(k, 'start'))
    k.post('connect', {'server': ch['id']})
    st = wait(lambda: (s := k.state())['status'] == 'problem' and s, 10)
    check(st and 'cannot be read any more' in st['why'] and 'Switzerland' in st['why'] and not st['retrying'] and len(tunnels(k, 'start')) == n, 'a file that cannot be read: it says so', says(k))
    k.post('connect', {'server': nl['id']})
    check(on(k, nl) and fetch(k) == NL, 'the other one still works', says(k))
    k.post('servers/remove', {'id': nl['id']})
    check(k.until('off', 10) and wait(lambda: not running(k), 5) and k.state()['server']['id'] == 'free', 'removed while in use: off, and the free servers are next', says(k))
    check(list(kept(k)) == [ch['id']], 'its file is gone, the other one stays', kept(k).keys())
    k.post('servers/remove', {'id': ch['id']})
    check(not kept(k) and 'way' not in (k.dir / 'config.json').read_text().split('"rules"')[0].replace('"always', ''), 'nothing of them is left', kept(k))
    check(k.proc.poll() is None, 'knet lives')
    k.stop()


# --- everything on this PC ---------------------------------------------------------------------------

def whole():
    k = knet('ways6')
    nl, ch = add(k, wire(NL), 'Netherlands'), add(k, ovpn(CH), 'Switzerland')
    k.put('settings', {'mode': 'everything'})
    k.post('connect', {'server': nl['id']})
    check(on(k, nl), 'mode everything', says(k))
    check(lib.carried(k) and len(tunnels(k, 'start')) == 1 and any(l.split()[2:3] == ['local'] for l in lib.heard(k, 'up ')), 'the helper carries the PC and knows that the way out is on it', lib.heard(k, 'up '))
    k.post('connect', {'server': ch['id']})
    check(on(k, ch) and lib.carried(k) and tunnels(k, 'start')[-1]['server'] == CH, 'to another file while everything goes through', says(k))
    behave(k, a40_3='gone')
    check(wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] == nl['id'], 40), 'one that stops answering is replaced here too', says(k))
    k.put('settings', {'mode': 'browsers'})
    check(on(k, nl) and wait(lambda: not lib.carried(k) and fetch(k) == NL, 5), 'to browsers while on', says(k))
    check(off(k) and lib.reg('Internet') == BEFORE, 'off: everything as it was', lib.reg('Internet'))
    k.stop()


def unchecked():
    """An OpenVPN file that does not make sure the other side is a server is added, and What happened says so."""
    k = knet('ways9')
    notes = lambda: [e['text'] for e in k.get('events') if 'does not check that the other side is a server' in e['text']]
    for n, (name, line) in enumerate((('Tls', 'remote-cert-tls server'), ('Old', 'ns-cert-type server'), ('Usage', 'remote-cert-ku a0'),
                                      ('Purpose', 'remote-cert-eku "TLS Web Server Authentication"'), ('Named', 'verify-x509-name vpn.example name'))):
        s = add(k, ovpn(f'{NET}.41.{n + 1}', line), name)
        check(s['kind'] == 'way' and not notes(), f'a file with "{line.split()[0]}" is added without a note', (s, notes()))
    bare = add(k, ovpn(f'{NET}.41.9'), 'Bare')
    check(bare['kind'] == 'way' and len(notes()) == 1 and notes()[0].startswith('Bare: ') and 'remote-cert-tls server' in notes()[0],
          'one without any such line is added too, and What happened names it and the line to ask for', notes())
    add(k, wire(f'{NET}.41.10'), 'Wire')
    check(len(notes()) == 1, 'a WireGuard file gets no such note', notes())
    add(k, ovpn(f'{NET}.41.9'), 'Bare')
    check(len(notes()) == 2, 'given again, it is said again', notes())
    check(all(t.endswith('"remote-cert-tls server".') for t in notes()), 'the note is whole', notes())
    add(k, ovpn(f'{NET}.41.11'), 'A name as long as a name may be ' + 'x' * 150)
    check(len(notes()) == 3 and notes()[2].endswith('"remote-cert-tls server".') and notes()[2].startswith('A file: '),
          'with a very long name the note is whole too, without the name', notes())
    k.stop()


parts = [adding, unchecked, login, use, another, nothing, wrong, later, whole]
chosen = sys.argv[1:]
try:
    # see it fail first: a site knows home when it sees it
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://{SITE}:{world.web.server_port}/').read()
    check(len(world.from_home()) == 1, 'a site that is asked from home sees home')
    world.came.clear()
    for part in parts:
        if not chosen or part.__name__ in chosen:
            print('---', part.__name__, flush=True)
            began = time.time()
            part()
            print(f'    {time.time() - began:.0f} s', flush=True)
finally:
    for k in started:
        k.stop()
    lib.reg_clear()
home = world.from_home()
check(not home, f'of {len(world.came)} requests at the sites and {len(world.asked)} questions for a name not one came from home', home[:5])
lib.done()
