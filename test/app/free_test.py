# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The free servers: from the first click to another country, and everything that can
go wrong on the way. The tunnel's process is a stand-in (fake_tunnel.py), the
internet is world.py. What counts most is at the end: no site ever saw home.

    python -u test/app/free_test.py [part ...]
"""
import json
import re
import subprocess
import sys
import threading
import time
import urllib.request

import lib

# in this build 127.77.x plays the internet
lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
import world
from world import NET, SITE, behave, fetch, running, tunnels

check, wait = lib.check, lib.wait
BEFORE = {'ProxyEnable': 0, 'ProxyServer': '10.1.2.3:8080', 'ProxyOverride': '<local>'}
started = []


def knet(name, lists=True, fresh=True, riseup=world.RISEUP, region='', **more):
    """A new installation of knet, with the lists of free servers at hand. region: the
    country Windows is set to."""
    lib.reg_clear()
    lib.reg_set('Internet', BEFORE)
    folder = lib.BUILD / name
    if fresh:
        lib.shutil.rmtree(folder, ignore_errors=True)
    # also without lists there is a folder: the real ones are never fetched here
    (folder / 'free').mkdir(parents=True, exist_ok=True)
    if lists:
        world.lists(folder / 'free', riseup)
    k = lib.Knet(name, env={'KNET_TUNNEL': world.TUNNEL, 'KNET_HELPER': lib.fake_helper(), 'KNET_REGION': region}, fresh=False, server=None, **more)
    if fresh and 'config' not in more:
        # only what a test needs: the rest is as in a new installation
        k.put('settings', {'check_address': False, 'proxy_port': lib.free_port()})
    k.proxy = k.get('settings')['proxy_port']
    started.append(k)
    return k


def says(k):
    s = k.state()
    return s['status'], s['why']


def there(k, country, seconds=20, address=None):
    """On, in this country (and the site sees that address). The state, or None."""
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] == country and s, seconds)
    return st and (address is None or fetch(k) == address) and st


def turn_on(k, **body):
    s, v = k.call('POST', 'connect', body)
    return '' if s == 200 else v['error']


def turn_off(k):
    """Off, and the tunnel is gone. The state says off at once, and somebody who is
    quick gets the same tunnel again."""
    k.post('disconnect')
    return k.until('off', 10) and wait(lambda: not running(k), 5)


# --- before the first yes -----------------------------------------------------------

def unasked():
    """Nothing of Riseup's is used before the user said yes to them, however knet is
    turned on, and none any more once that is taken back."""
    k = knet('free0', yes=False)
    missing = lambda why: 'belong to Riseup' in why and 'say yes' in why
    check(k.get('settings')['riseup'] is False, 'a new installation has not said yes')
    f = wait(lambda: (f := k.get('free'))['countries'] and not f['loading'] and f, 5)
    check(f and len(f['countries']) == 5 and f['says'] == '', 'the countries can be looked at', f)
    # when knet says it fetched what (0 never)
    fetched = lambda what: json.loads((k.dir / 'free.json').read_text())['lines'][0][what]
    check(fetched('gateways') != 0 and (fetched('pass'), fetched('ca')) == (0, 0), 'but Riseup was not asked for a pass', (fetched('pass'), fetched('ca')))
    for body in ({}, {'mode': 'apps'}, {'country': 'NL'}, {'server': 'free', 'country': ''}):
        said = turn_on(k, **body)
        check(missing(said), f'turning on with {body}: "{said}"')
    check(k.state()['status'] == 'off' and k.get('settings')['country'] == '' and k.get('settings')['mode'] == 'browsers' and tunnels(k, 'start') == [], 'and nothing happened', says(k))
    k.put('settings', {'connect_on_start': True})
    k.stop()
    k = knet('free0', fresh=False)
    st = k.until('problem', 10)
    time.sleep(2)
    check(st and missing(st['why']) and not st['retrying'] and tunnels(k, 'start') == [] and lib.reg('Internet') == BEFORE, 'turned on by itself at the start: it says what is missing', says(k))

    # the volunteers are others: a yes to them is enough for their countries
    k.put('settings', {'volunteers': True, 'auto_next': True})
    turn_on(k, country='JP')
    check(there(k, 'JP', 20), 'a country of the volunteers works', says(k))
    said = turn_on(k, country='NL')
    check(missing(said) and there(k, 'JP', 2), 'changing from there to Riseup asks first, and stays', said)
    turn_off(k)

    k.put('settings', {'riseup': True, 'country': ''})
    check(turn_on(k) == '' and there(k, 'FR', 15), 'after the yes: on', says(k))
    check(fetched('pass') != 0 and fetched('ca') != 0, 'with a pass')
    n = len(tunnels(k, 'start'))
    k.put('settings', {'riseup': False})
    st = wait(lambda: missing((s := k.state())['why']) and s, 10)
    check(st and wait(lambda: not running(k), 5) and st['status'] != 'on', 'taken back while on: the tunnel ends, and it says why', says(k))
    check(len(tunnels(k, 'start')) == n, 'and no other one starts', len(tunnels(k, 'start')) - n)
    k.put('settings', {'riseup': True})
    check(turn_on(k) == '' and there(k, 'FR', 15), 'said yes again: on', says(k))

    # taken back while a server is still on its way: it does not come up and stay
    turn_off(k)
    behave(k, all='up 3000')
    n = len(tunnels(k, 'start'))
    check(turn_on(k) == '' and wait(lambda: len(tunnels(k, 'start')) > n, 5), 'turned on, and the server takes its time')
    k.put('settings', {'riseup': False})
    st = wait(lambda: missing((s := k.state())['why']) and s, 12)
    time.sleep(1.5)
    check(st and st['status'] != 'on' and k.state()['status'] != 'on' and not running(k), 'taken back while it was connecting: no tunnel stays, and it says why', says(k))
    # a choice made now is only a choice: it is kept, and knet stays off
    s, v = k.call('PUT', 'settings', {'country': 'NL'})
    check(s == 200 and k.get('settings')['country'] == 'NL' and k.state()['status'] != 'on' and not running(k), 'a country chosen after that is kept, and nothing starts', (s, v, says(k)))
    behave(k)
    k.stop()


# --- the first click ----------------------------------------------------------------

def first():
    k = knet('free1')
    st, settings, servers = k.state(), k.get('settings'), k.get('servers')
    s = st['server']
    check((settings['server'], settings['mode'], settings['country'], settings['volunteers'], settings['move_minutes'], settings['riseup']) == ('free', 'browsers', '', False, 0, True),
          'a new installation: free servers, browsers, no volunteers', settings)
    check([x['id'] for x in servers] == ['free', 'laptop'] and servers[0]['kind'] == 'free' and servers[0]['name'] == 'Free servers' and servers[0]['chosen'], 'they are the first entry', servers)
    check((s['id'], s['kind'], s['name'], s['country'], s['chosen_country'], s['city'], s['by']) == ('free', 'free', 'Fastest free server', '', '', '', '') and st['address']['can_move'] is False, 'off: the state', s)
    check(st['version'] == re.search(r'^version = "([0-9.]+)"', (lib.ROOT / 'kryos.toml').read_text(), re.M).group(1), 'version', st['version'])
    f = wait(lambda: (f := k.get('free'))['countries'] and not f['loading'] and f, 5)
    check(f and [(c['code'], c['by'], c['servers']) for c in f['countries']] == [('FR', 'riseup', 3), ('NL', 'riseup', 2), ('US', 'riseup', 1), ('JP', 'volunteer', 2), ('KR', 'volunteer', 1)]
          and set(f) == {'at', 'loading', 'says', 'home', 'home_name', 'countries'} and (f['home'], f['home_name']) == ('', '') and set(f['countries'][0]) == {'code', 'name', 'by', 'servers', 'ms'} and f['says'] == '' and abs(f['at'] - time.time()) < 20, 'the countries', f)

    t = time.time()
    check(turn_on(k) == '', 'one click')
    st = k.until('on', 15)
    took = time.time() - t
    check(st and lib.within(took, 4), f'on after {took:.1f} s', says(k))
    s = st['server']
    check((s['country'], s['name'], s['city'], s['by'], s['chosen_country']) == ('FR', 'France', 'Paris', 'riseup', '') and st['why'] == '', 'the state says where', s)
    check(st['address']['can_move'] and not st['address']['can_generate'], 'another address can be had, made-up ones not', st['address'])
    check(not (k.dir / 'helper.log').exists(), 'Windows was asked nothing')
    reg = lib.reg('Internet')
    check(reg.get('ProxyEnable') == 1 and str(k.proxy) in reg.get('ProxyServer', ''), 'the browsers go through knet', reg)
    check(fetch(k) == NET + '.33.1', 'a site sees the quickest server')
    n = len(world.asked)
    check(fetch(k, 'shop.example') == NET + '.33.1' and {x[1:] for x in world.asked[n:]} == {(NET + '.33.1', 'shop.example', 'server')}, 'its name was asked there too, at the name server of the tunnel', world.asked[n:])
    check(wait(lambda: k.state()['latency_ms'] == 42, 8), 'how far it is comes from the tunnel', k.state()['latency_ms'])
    t = k.post('servers/test', {'id': 'free'})
    check(t['ok'] and '42 ms' in t['says'], 'test', t)
    up = [e['text'] for e in k.get('events?after=0') if e['text'].startswith('The tunnel is up')]
    check(up == ['The tunnel is up. Sites see Paris, France.'], 'an event', up)
    f = tunnels(k, 'start')
    check(len(f) == 1 and f[0]['kind'] == 2 and f[0]['names'] == 0 and f[0]['user'] == '' and '<cert>' in f[0]['conf'], 'one tunnel, with Riseup\'s certificate', len(f))
    text = json.dumps([k.state(), k.get('servers'), k.get('free'), k.get('events?after=0'), k.get('settings')]) + (k.dir / 'config.json').read_text()
    check(NET + '.33' not in text and 'BEGIN' not in text, 'no address of a server and no key on the page or in the settings')
    kids = sorted(n.lower() for _, n in lib.children(k.proc.pid))
    check(kids.count('knet.exe') == 2, 'only the practice server and the watcher beside the tunnel', kids)

    k.post('disconnect')
    check(k.until('off', 10) and wait(lambda: not [x for x in lib.children(k.proc.pid)], 5), 'off: nothing runs any more', lib.children(k.proc.pid))
    reg = lib.reg('Internet')
    check(reg == BEFORE, 'the Windows proxy is as it was', reg)
    s = k.state()['server']
    check((s['country'], s['city'], s['by'], s['name']) == ('', '', '', 'Fastest free server'), 'and the state', s)
    t = time.time()
    turn_on(k)
    check(k.until('on', 10), f'on again after {time.time() - t:.1f} s', says(k))
    check(k.stop() == 0, 'quit while on')
    check(lib.reg('Internet') == BEFORE, 'the proxy is back')


# --- a country ---------------------------------------------------------------------

def country():
    k = knet('free2')
    check(turn_on(k, country='NL') == '' and there(k, 'NL', 10, NET + '.31.1'), 'straight to the Netherlands', k.state()['server'])
    s = k.state()['server']
    check((s['name'], s['city'], s['chosen_country']) == ('Netherlands', 'Amsterdam', 'NL') and k.get('settings')['country'] == 'NL', 'the state says so', s)
    h = world.Hammer(k)
    download = world.Stream(k)
    wait(lambda: download.bytes > 3000, 5)
    t = time.time()
    check(turn_on(k, country='US') == '' and there(k, 'US', 10, NET + '.10.1'), f'to another country while on ({time.time() - t:.1f} s)', k.state()['server'])
    check(wait(lambda: download.over, 5), 'what was open has ended')
    check(k.state()['address']['can_move'] is False, 'one server there: no other address')
    code, v = k.call('POST', 'address/new')
    check(code == 400 and v['error'] == 'There is no other free server in the United States right now. Choose another country, or try again in a few minutes.', 'and it says so', v)
    # as a setting, and back to the fastest
    s, v = k.call('PUT', 'settings', {'country': ''})
    check(s == 200 and there(k, 'FR', 10, NET + '.33.1') and k.state()['server']['chosen_country'] == '', 'the setting does the same', (v, k.state()['server']))
    got = h.stop()
    check({r for _, r in got} <= {None, NET + '.31.1', NET + '.10.1', NET + '.33.1'} and len(got) > 20, f'{len(got)} connections meanwhile: from one of the three, or none', {r for _, r in got})
    for what, body, why in (('one that is no country', {'country': 'nl'}, None), ('three letters', {'country': 'NLD'}, None), ('a number', {'country': 5}, None),
                            ('one without a server', {'country': 'BR'}, 'There is no free server in that country right now.')):
        s, v = k.call('POST', 'connect', body)
        check(s == 400 and v['error'].endswith('.') and (why is None or v['error'] == why), what + ' is refused', v)
    check(k.state()['status'] == 'on' and k.get('settings')['country'] == '', 'and changed nothing', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once', world.most_at_once(k))
    k.stop()


# --- the user's own country ----------------------------------------------------------

def home():
    """"The fastest" is somewhere else than at home, when there is a choice."""
    near = [world.NEAR] + world.RISEUP
    k = knet('free13', riseup=near)
    f = wait(lambda: (f := k.get('free'))['countries'] and f, 5)
    turn_on(k)
    check((f['home'], f['home_name']) == ('', '') and there(k, 'US', 10, world.NEAR[0]), 'Windows says no country: the quickest one, wherever it is', says(k))
    k.stop()
    for wrong in ('us', 'USA', '1', '\u00e4', 'X1'):
        k = knet('free13', riseup=near, region=wrong)
        f = wait(lambda: (f := k.get('free'))['countries'] and f, 5)
        check((f['home'], f['home_name']) == ('', ''), f'{wrong!r} is no country', f['home'])
        k.stop()

    k = knet('free13', riseup=near, region='US')
    f = wait(lambda: (f := k.get('free'))['countries'] and f, 5)
    check((f['home'], f['home_name']) == ('US', 'United States'), 'Windows is set to the United States: the page is told', (f['home'], f['home_name']))
    check(k.state()['server']['name'] == 'Fastest free server', 'the words stay as they are', k.state()['server'])
    turn_on(k)
    check(there(k, 'FR', 10, NET + '.33.1'), 'the quickest is in Miami: the press ends in France', says(k))
    seen = {fetch(k)}
    for i in range(3):
        k.until('on', 10)
        k.call('POST', 'address/new')
        seen.add(wait(lambda: k.state()['status'] == 'on' and (a := fetch(k)) not in seen and a, 8) or '')
    seen.discard('')
    check(len(seen) > 2 and not any(a.startswith(NET + '.10.') for a in seen), 'another address is not at home either', seen)
    turn_on(k, country='US')
    check(there(k, 'US', 10), 'chosen by name: there it is', says(k))
    # nothing else answers: better at home than not at all
    behave(k, all='gone', a10_9='up', a10_1='up')
    turn_on(k, country='')
    check(there(k, 'US', 60), 'only the ones at home answer: one of them', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once')
    k.stop()


# --- servers that do not answer -----------------------------------------------------

def dead():
    k = knet('free3')
    behave(k, a31_1='dead')
    seen = []
    t = time.time()
    turn_on(k, country='NL')

    def look():
        s = k.state()
        if s['status'] != 'on' and (s['status'], s['why']) not in seen:
            seen.append((s['status'], s['why']))
        return s['status'] == 'on'
    wait(look, 20, 0.03)
    took = time.time() - t
    check(there(k, 'NL', 1, NET + '.31.2') and took > 5 and lib.within(took, 10), f'the first one is dead: the next after {took:.1f} s', says(k))
    check({a for a, _ in seen} == {'connecting'}, 'connecting all the time', seen)
    words = [w for _, w in seen]
    check('Trying a free server in Amsterdam.' in words and 'The free server in Amsterdam did not answer. Trying another one there.' in words, 'and it says what it does', words)

    # the one in use goes silent: about 12 seconds later another one of the same country
    h = world.Hammer(k)
    behave(k, a31_2='dead')
    t = time.time()
    lost = wait(lambda: (s := k.state())['status'] != 'on' and s, 15)
    took = time.time() - t
    check(lost and took > 9 and lib.within(took, 12) and lost['status'] == 'problem' and lost['retrying'], f'silent: noticed after {took:.1f} s', lost and (lost['status'], lost['why']))
    back = there(k, 'NL', 12, NET + '.31.1')
    took = time.time() - t
    check(back and lib.within(took, 17), f'another one of the same country after {took:.1f} s', says(k))
    check('The tunnel was lost.' in lib.texts(k), 'with an event')

    # it answers again before anybody gave up: the same one goes on
    behave(k, a31_1='gone')
    wait(lambda: k.state()['status'] != 'on', 5)
    behave(k)
    check(there(k, 'NL', 8, NET + '.31.1') and len(tunnels(k, 'start')) == 3, 'back in time: the same server, the same tunnel', len(tunnels(k, 'start')))

    # nobody in the country answers
    behave(k, a31_1='gone', a31_2='dead')
    t = time.time()
    st = there(k, 'FR', 30, NET + '.33.1')
    took = time.time() - t
    note = 'No free server in the Netherlands answers right now, so you leave from France.'
    check(st and lib.within(took, 18) and st['why'] == note and st['server']['chosen_country'] == 'NL' and st['server']['name'] == 'France', f'none left there: the fastest of all after {took:.1f} s, and it says so', st and (st['why'], st['server']))
    check(note in lib.texts(k), 'with an event')
    got = h.stop()
    check({r for _, r in got} <= {None, NET + '.31.1', NET + '.31.2', NET + '.33.1'}, f'{len(got)} connections meanwhile, none from home', {r for _, r in got})

    # another click asks the chosen country again
    behave(k)
    check(turn_on(k) == '' and there(k, 'NL', 12) and k.state()['why'] == '', 'asked again: the chosen country', says(k))

    # without "another country"
    k.put('settings', {'auto_next': False})
    behave(k, a31_1='gone', a31_2='dead')
    st = wait(lambda: (s := k.state())['status'] == 'problem' and 'keeps trying' in s['why'] and 'No free server' in s['why'] and s, 30)
    check(st and st['why'] == 'No free server in the Netherlands answers right now. knet keeps trying.' and st['wanted'] and st['retrying'], 'with the setting off it stays, and says so', says(k))
    n = len(world.came)
    check(fetch(k) is None and len(world.came) == n, 'and no site is reached', world.came[n:])
    check(lib.reg('Internet').get('ProxyEnable') == 1, 'the browsers still point at knet')
    behave(k)
    check(there(k, 'NL', 45), 'back as soon as one answers', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once', world.most_at_once(k))
    k.stop()


def lame():
    """A gateway that is out of order the worst way: it lets knet in and answers names,
    quicker than all others, but no connection gets through it. Never "on" with it."""
    k = knet('free14')
    behave(k, a33_1='lame')
    seen = []
    h = world.Hammer(k)
    t = time.time()
    turn_on(k)

    def look():
        s = k.state()
        if (s['status'], s['why']) not in seen:
            seen.append((s['status'], s['why']))
        return s['status'] == 'on'
    wait(look, 20, 0.03)
    took = time.time() - t
    first = fetch(k)
    check(first in (NET + '.33.2', NET + '.33.3') and lib.within(took, 5), f'the quickest lets nothing through: the next after {took:.1f} s', (first, says(k)))
    check([a for a, _ in seen].count('on') == 1 and seen[-1][0] == 'on' and len(tunnels(k, 'start')) == 2, 'never on before that', seen)
    check('The free server in Paris lets nothing through. Trying another one there.' in [w for _, w in seen], 'and it says what it does', seen)

    # the one in use gets like that
    n = len(tunnels(k, 'start'))
    behave(k, **{NET + '.33.1': 'lame', first: 'lame'})
    t = time.time()
    lost = wait(lambda: (s := k.state())['status'] != 'on' and s, 8, 0.03)
    # the first look may come when it is trying the next one already
    check(lost and (lost['status'] == 'connecting' or lost['why'] in (
        'The free server in Paris lets nothing through any more. knet takes another one.',
        'The free server in Paris lets nothing through. Trying another one there.')), 'the one in use gets like that: noticed', lost and (lost['status'], lost['why']))
    second = wait(lambda: k.state()['status'] == 'on' and (a := fetch(k)) not in (NET + '.33.1', first) and a, 10)
    check(second and len(tunnels(k, 'start')) == n + 1, f'another one after {time.time() - t:.1f} s', (second, says(k)))
    got = h.stop()
    check({r for _, r in got} <= {None, first, second}, f'{len(got)} connections meanwhile, none from home', {r for _, r in got})
    saved = json.loads((k.dir / 'free' / 'free.json').read_text(encoding='utf-8')) if (k.dir / 'free' / 'free.json').exists() else json.loads((k.dir / 'free.json').read_text(encoding='utf-8'))
    mute = {x['address']: x['mute'] - time.time() for x in saved['lines'] if x.get('mute')}
    check(set(mute) == {NET + '.33.1', first} and all(21000 < v <= 21601 for v in mute.values()), 'both are left alone for six hours', mute)
    k.stop()

    # the next start does not lose time with them again
    k = knet('free14', fresh=False)
    behave(k, **{NET + '.33.1': 'lame', first: 'lame'})
    n = len(tunnels(k, 'start'))
    turn_on(k)
    check(k.until('on', 10) and fetch(k) == second and len(tunnels(k, 'start')) == n + 1, 'a new start goes straight to the one that works', (says(k), [x['server'] for x in tunnels(k, 'start')[n:]]))

    # nobody else in the country: asked for by name they are tried again
    behave(k, all='lame', a31_1='up')
    turn_on(k, country='FR')
    st = there(k, 'NL', 20, NET + '.31.1')
    check(st and st['why'] == 'No free server in France answers right now, so you leave from the Netherlands.', 'none in the country lets anything through: the fastest elsewhere, and it says so', says(k))
    behave(k)
    turn_on(k, country='FR')
    check(there(k, 'FR', 12), 'they work again: used again when no other is left', says(k))
    check(world.most_at_once(k) == 1, 'never two tunnels at once', world.most_at_once(k))
    k.stop()


def nobody():
    """No server answers at all; then one does. And a server that says no."""
    k = knet('free4')
    behave(k, all='dead')
    # the question before the tunnel is answered or not: that is no proof
    world.mute.update(ip for ip, *_ in world.RISEUP)
    t = time.time()
    turn_on(k)
    try:
        st = wait(lambda: (s := k.state())['status'] == 'problem' and s, 60)
        took = time.time() - t
        check(st and st['why'] == 'No free server answered. This network may not let them through. knet keeps trying.' and st['retrying'], f'nobody answers: said after {took:.0f} s', says(k))
        tried = [r['server'] for r in tunnels(k, 'start')]
        check(sorted(tried) == sorted(r[0] for r in world.RISEUP), 'each of Riseup\'s was tried once, no volunteer', tried)
        check(wait(lambda: not running(k), 3), 'no tunnel is left running')
        n = len(world.came)
        check(fetch(k) is None and len(world.came) == n, 'no site is reached')
    finally:
        world.mute.clear()
    behave(k)
    check(k.until('on', 40), 'back by itself', says(k))
    was = fetch(k)
    behave(k, **{was: 'refuse The server did not accept the certificate.'})
    t = time.time()
    check(wait(lambda: fetch(k) not in (None, was), 5), f'a server that says no is left at once ({time.time() - t:.1f} s)', says(k))
    # the tunnel's process itself dies: started again, the same server
    k.until('on', 5)
    here = fetch(k)
    kid = running(k)
    h = world.Hammer(k)
    subprocess.run(['taskkill', '/F', '/T', '/PID', str(kid[0])], capture_output=True, creationflags=lib.FLAGS)
    time.sleep(0.5)
    check(k.until('on', 10) and wait(lambda: fetch(k) == here, 5), 'its process is killed: it comes back with the same server', (says(k), here))
    got = h.stop()
    # it may be back so soon that nothing fails
    check(got and {r for _, r in got} <= {None, here}, 'what was asked meanwhile failed, or came from there', (len(got), {r for _, r in got}))
    k.stop()


# --- another address ------------------------------------------------------------------

def address():
    k = knet('free5')
    turn_on(k, country='FR')
    there(k, 'FR', 10)
    h = world.Hammer(k)
    seen = [fetch(k)]
    for i in range(3):
        download = world.Stream(k)
        wait(lambda: download.bytes > 3000, 5)
        t = time.time()
        code, v = k.call('POST', 'address/new')
        new = wait(lambda: k.state()['status'] == 'on' and (a := fetch(k)) and a != seen[-1] and a, 10)
        took = time.time() - t
        seen.append(new)
        # traffic goes the new way a moment before knet says so
        said = wait(lambda: (st := k.state())['status'] == 'on' and st['server']['country'] == 'FR', 3)
        check(code == 200 and v == {} and new and said, f'another address in the same country ({took:.1f} s): {new}', (code, v, says(k)))
        check(wait(lambda: download.over, 3), 'what was open has ended')
    check(set(seen) == {NET + '.33.1', NET + '.33.2', NET + '.33.3'}, 'all three had their turn', seen)
    # the fastest: any country of Riseup's
    k.put('settings', {'country': ''})
    there(k, 'FR', 10)
    was = fetch(k)
    k.post('address/new')
    new = wait(lambda: k.state()['status'] == 'on' and (a := fetch(k)) and a != was and a, 10)
    check(new and new != was, 'with the fastest: another server', (was, new))
    # the other one does not work: it stays with the one it had, and says so
    k.put('settings', {'country': 'NL'})
    there(k, 'NL', 10)
    was = fetch(k)
    other = {NET + '.31.1': NET + '.31.2', NET + '.31.2': NET + '.31.1'}[was]
    behave(k, **{other: 'dead'})
    k.post('address/new')
    time.sleep(1)
    check(wait(lambda: k.state()['status'] == 'on' and fetch(k) == was, 15), 'the other one is dead: back to the one it had', says(k))
    check('No other free server answered, so knet stays with the one it had.' in lib.texts(k), 'with an event', lib.texts(k)[-3:])
    behave(k)

    # every ten minutes, from the click on
    k.put('settings', {'country': 'FR'})
    there(k, 'FR', 10)
    was = fetch(k)
    lib.skip(k, 5000)
    time.sleep(1.5)
    check(k.state()['address']['next_at'] is None and fetch(k) == was, 'without a timer nothing changes, and there is no next time')
    k.put('settings', {'move_minutes': 10})
    st = k.state()
    check(st['address']['next_at'] and 595 < st['address']['next_at'] - st['now'] <= 601, 'the page is told when', st['address'])
    lib.skip(k, 5590)
    time.sleep(1.5)
    check(fetch(k) == was, 'not before the time is up')
    lib.skip(k, 5601)
    new = wait(lambda: (a := fetch(k)) and a != was and a, 10)
    check(new and k.until('on', 5), 'after ten minutes: another address by itself', (was, new))
    st = wait(lambda: (s := k.state())['address']['next_at'] and s, 5)
    check(st and 580 < st['address']['next_at'] - st['now'] <= 601, 'and the next time is told', st and st['address'])
    lib.skip(k, 6300)
    check(wait(lambda: (a := fetch(k)) and a != new, 10), 'and again')
    k.put('settings', {'country': 'US'})
    there(k, 'US', 10)
    n = len(tunnels(k, 'start'))
    lib.skip(k, 7000)
    check(wait(lambda: 'The address stays the same: no other free server answers right now.' in lib.texts(k), 10) and fetch(k) == NET + '.10.1' and len(tunnels(k, 'start')) == n,
          'only one there: it stays, undisturbed', lib.texts(k)[-2:])
    for bad in (5, -10, 61, '10'):
        s, v = k.call('PUT', 'settings', {'move_minutes': bad})
        check(s == 400 and v['error'].endswith('.'), f'move_minutes {bad!r} is refused', v)
    k.put('settings', {'move_minutes': 0})
    got = h.stop()
    check(all(r is None or r.startswith(NET + '.') for _, r in got), f'{len(got)} connections meanwhile, none from home', {r for _, r in got})
    check(world.most_at_once(k) == 1, 'never two tunnels at once', world.most_at_once(k))
    turn_off(k)
    code, v = k.call('POST', 'address/new')
    check(code == 400 and v['error'].endswith('.'), 'while off there is nothing to change', v)
    k.stop()


# --- volunteers -----------------------------------------------------------------------

def volunteers():
    k = knet('free6')
    wait(lambda: k.get('free')['countries'], 5)
    why = 'The free servers in Japan belong to volunteers. They can see your home address and which sites you visit, and they keep records. Allow servers of volunteers first.'
    check(turn_on(k, country='JP') == why and k.state()['status'] == 'off', 'not without being told', turn_on(k, country='JP'))
    s, v = k.call('PUT', 'settings', {'country': 'JP'})
    check(s == 400 and v['error'] == why and k.get('settings')['country'] == '', 'nor as a setting', v)
    s, v = k.call('PUT', 'settings', {'country': 'JP', 'volunteers': True})
    check(s == 200 and k.get('settings')['volunteers'] is True, 'allowed and chosen with one click', v)
    turn_on(k)
    st = there(k, 'JP', 15)
    first = fetch(k)
    f = tunnels(k, 'start')
    who = {NET + '.81.1': 'volunteer', NET + '.81.2': 'university'}
    check(st and st['server']['by'] == who.get(first) and st['server']['name'] == 'Japan', 'on in Japan', (first, st and st['server'], says(k)))
    check(f[-1]['names'] == 1 and (f[-1]['user'], f[-1]['password']) == ('vpn', 'vpn'), 'names over TLS, with their login', (f[-1]['names'], f[-1]['user']))
    n = len(world.asked)
    check(fetch(k, 'shop.example') == first and {x[1:] for x in world.asked[n:]} == {(first, 'shop.example', 'tls')}, 'a name is not asked at their name server but over TLS, through them', world.asked[n:])
    k.post('address/new')
    new = wait(lambda: k.state()['status'] == 'on' and (a := fetch(k)) and a != first and a, 15)
    check(new in who and k.state()['server']['by'] == who[new], 'another address there', (new, k.state()['server']))
    # no longer allowed: at once a server of Riseup's
    k.put('settings', {'volunteers': False})
    st = there(k, 'FR', 15, NET + '.33.1')
    check(st and k.get('settings')['country'] == '' and 'Servers of volunteers are off, so knet uses the fastest free server from now on.' in lib.texts(k), 'not allowed any more: away from there', (says(k), k.state()['server']))
    # France has a volunteer too: that one is never used
    k.put('settings', {'volunteers': True})
    turn_on(k, country='FR')
    there(k, 'FR', 10)
    behave(k, a33_1='gone', a33_2='dead', a33_3='dead')
    check(there(k, 'NL', 40), 'all of Riseup\'s in France are dead: another country, not a stranger', says(k))
    check(NET + '.33.99' not in [r['server'] for r in tunnels(k, 'start')], 'the volunteer in France was not touched')
    # a volunteer's country without anybody: Riseup's fastest, never another volunteer
    behave(k, a82_1='dead')
    turn_on(k, country='KR')
    st = wait(lambda: (s := k.state())['status'] == 'on' and s['server']['country'] != 'KR' and s, 30)
    names = {'FR': 'France', 'NL': 'the Netherlands', 'US': 'the United States'}
    check(st and st['server']['by'] == 'riseup' and st['why'] == f'No free server in South Korea answers right now, so you leave from {names[st["server"]["country"]]}.', 'South Korea is dead: one of Riseup\'s, and it says so', says(k))
    k.stop()

    # their country has left the list while the tunnel goes on: "not allowed" counts all the same
    began = time.time()
    k = knet('free6b')
    k.put('settings', {'country': 'KR', 'volunteers': True})
    turn_on(k)
    check(there(k, 'KR', 15, NET + '.82.1'), 'on in South Korea', (says(k), world.knocks[-8:], lib.texts(k)[-6:], k.get('free')['countries']))
    world.lists(k.dir / 'free', relays=[r for r in world.RELAYS if r[3] != 'KR'])
    time.sleep(max(0, began + 63 - time.time()))
    s, f = k.call('POST', 'free/load', {})
    check('KR' not in [c['code'] for c in f['countries']] and k.state()['server']['country'] == 'KR', 'the list has no South Korea any more, the tunnel is still up', f)
    k.put('settings', {'volunteers': False})
    st = there(k, 'FR', 15, NET + '.33.1')
    check(st and st['server']['by'] == 'riseup' and k.get('settings')['country'] == '', 'not allowed any more: away from there', (says(k), k.state()['server']))
    # Riseup has left the chosen country and a volunteer is there: that one is not even asked whether it answers
    k.put('settings', {'country': 'NL'})
    check(there(k, 'NL', 15), 'on in the Netherlands', says(k))
    turn_off(k)
    k.stop()
    (k.dir / 'free.json').unlink()
    world.lists(k.dir / 'free', riseup=[r for r in world.RISEUP if r[2] != 'NL'], relays=[(NET + '.82.1', 1194, True, 'NL', 'Netherlands', 'nobody')])
    k = knet('free6b', lists=False, fresh=False)
    world.knocks.clear()
    n = len(tunnels(k, 'start'))
    turn_on(k)
    st = k.until('problem', 15)
    check(st and st['why'].startswith('The free servers in the Netherlands belong to volunteers.') and not st['retrying'], 'only a volunteer is left there: it says so', says(k))
    check(NET + '.82.1' not in world.knocks and len(tunnels(k, 'start')) == n, 'and nothing was sent to the volunteer', world.knocks)
    check(turn_on(k, country='') == '' and there(k, 'FR', 15), 'the fastest works', says(k))
    k.stop()


# --- the lists --------------------------------------------------------------------------

def the_lists():
    k = knet('free7', lists=False)
    f = wait(lambda: (f := k.get('free'))['says'] and f, 5)
    check(f and f['countries'] == [] and f['at'] == 0 and f['says'].startswith('The list of free servers could not be fetched.'), 'no list: a sentence', f)
    turn_on(k)
    st = k.until('problem', 10)
    check(st and st['why'].startswith('The list of free servers could not be fetched.') and st['retrying'], 'on without a list: the same sentence, and it keeps trying', says(k))
    world.lists(k.dir / 'free')
    check(k.until('on', 40), 'the list is there: on by itself', says(k))
    f = k.get('free')
    check(len(f['countries']) == 5 and f['says'] == '', 'and the page has it', f)
    # the volunteers' list is slow: it holds nobody up
    k.stop()
    k = knet('free7', lists=False)
    world.lists(k.dir / 'free')
    (k.dir / 'free' / 'vpngate.csv.ms').write_text('6000')
    t = time.time()
    turn_on(k)
    check(k.until('on', 5), f'a slow list of the volunteers does not matter ({time.time() - t:.1f} s)', says(k))
    check(k.get('free')['loading'] is True and len(k.get('free')['countries']) == 3, 'the page sees that it is on its way')
    check(wait(lambda: len(k.get('free')['countries']) == 5, 10), 'and then it is there')
    k.stop()
    # an old list is used when there is no new one
    for x in (k.dir / 'free').iterdir():
        x.unlink()
    k = knet('free7', lists=False, fresh=False)
    f = k.get('free')
    check(len(f['countries']) == 5, 'the list of last time is there after a new start', f)
    turn_on(k)
    check(k.until('on', 10), 'and good enough', says(k))
    k.stop()
    text = (k.dir / 'free.json').read_text()
    check('PRIVATE KEY' not in text, 'the key in it is not readable')

    # the certificate is renewed before it ends; a service that hands out short ones is not
    # asked for the next one at once
    k = knet('free8', lists=False)
    old = world.lists(k.dir / 'free', days=3)
    turn_on(k)
    k.until('on', 10)
    turn_off(k)
    new = world.lists(k.dir / 'free')
    for _ in range(2):
        turn_on(k)
        k.until('on', 10)
        turn_off(k)
    confs = [r['conf'].replace('\r', '') for r in tunnels(k, 'start')]
    check(len(confs) == 3 and all(old.strip() in c for c in confs), 'a certificate with three days left that was fetched just now is kept', len(confs))
    # half a day later
    k.stop()
    saved = k.dir / 'free.json'
    text, n = re.subn(r'("pass":)(\d+)', lambda m: m[1] + str(int(m[2]) - 13 * 3600), saved.read_text(encoding='utf-8'), count=1)
    saved.write_text(text, encoding='utf-8', newline='')
    k = knet('free8', lists=False, fresh=False)
    # it is fetched beside the connecting: the next time at the latest it is used
    for _ in range(2):
        turn_on(k)
        k.until('on', 10)
        turn_off(k)
    turn_on(k)
    k.until('on', 10)
    confs = [r['conf'].replace('\r', '') for r in tunnels(k, 'start')]
    check(n == 1 and old.strip() in confs[0] and new.strip() in confs[-1], 'half a day later a certificate that is about to end is replaced', len(confs))

    # asked for by the user
    n = k.get('free')['at']
    s, f = k.call('POST', 'free/load', {})
    check(s == 200 and set(f) == {'at', 'loading', 'says', 'home', 'home_name', 'countries'} and f['at'] >= n and not f['loading'], 'get the lists again', f)
    k.stop()


# --- starts ----------------------------------------------------------------------------------

def starts():
    k = knet('free10')
    k.put('settings', {'connect_on_start': True, 'country': 'NL'})
    turn_on(k)
    there(k, 'NL', 10)
    check(k.stop() == 0, 'quit')
    k = knet('free10', fresh=False)
    check(there(k, 'NL', 10), 'on by itself at the next start, in the same country', says(k))

    # ended hard: the watcher puts the proxy back, the tunnel ends, nobody reads "on"
    kids = [p for p, _ in lib.children(k.proc.pid)]
    f = wait(lambda: (f := lib.status_file(k)) and f['status'] == 'on' and f, 3)
    check(f and f['on'] is True and f['server'] == 'Netherlands' and f['pid'] == k.proc.pid, 'the status file', lib.status_file(k))
    k.proc.kill()
    k.proc.wait(5)
    check(wait(lambda: lib.reg('Internet') == BEFORE, 5), 'ended hard: the proxy is back', lib.reg('Internet'))
    check(wait(lambda: not [p for p in kids if lib.alive(p)], 5), 'and nothing of it runs any more', [p for p in kids if lib.alive(p)])
    check(wait(lambda: lib.status_file(k) is None, 3), 'and the status file does not say "on" for ever', lib.status_file(k))

    # pause
    k = knet('free10', fresh=False)
    there(k, 'NL', 10)
    k.post('pause', {'minutes': 15})
    check(k.until('off', 10) and wait(lambda: not running(k), 5), 'pause: no tunnel', lib.children(k.proc.pid))
    check(lib.reg('Internet') == BEFORE, 'and the normal connection')
    lib.skip(k, 901)
    check(there(k, 'NL', 15), 'on again by itself', says(k))
    k.stop()


# --- modes ----------------------------------------------------------------------------------

def modes():
    k = knet('free11')
    k.put('settings', {'mode': 'apps'})
    turn_on(k)
    there(k, 'FR', 10)
    check(lib.reg('Internet') == BEFORE and fetch(k) == NET + '.33.1', 'mode apps: the proxy of knet works, Windows is untouched')
    h = world.Hammer(k)
    k.put('settings', {'mode': 'browsers'})
    check(wait(lambda: lib.reg('Internet').get('ProxyEnable') == 1, 10) and there(k, 'FR', 10), 'to browsers while on', says(k))
    k.put('settings', {'mode': 'everything', 'try_first': False})
    check(wait(lambda: lib.carried(k), 15) and there(k, 'FR', 10), 'to everything while on: the helper carries the PC', (says(k), lib.helper_log(k)[-300:]))
    ups = lib.heard(k, 'up ')
    check(ups and ups[-1].split()[2] == 'local', 'and knows that the way out is on this PC', ups)
    check(len(tunnels(k, 'start')) == 1, 'all with the same tunnel', len(tunnels(k, 'start')))
    behave(k, a33_1='dead')
    check(wait(lambda: k.state()['status'] == 'on' and tunnels(k, 'start')[-1]['server'] != NET + '.33.1', 25), 'one that goes silent is replaced here too', says(k))
    check(lib.carried(k), 'and the PC stays carried')
    behave(k)
    k.put('settings', {'mode': 'browsers'})
    check(wait(lambda: not lib.carried(k), 10) and k.until('on', 10), 'and back', says(k))
    got = h.stop()
    check(all(r is None or r.startswith(NET + '.') for _, r in got), f'{len(got)} connections meanwhile, none from home', {r for _, r in got})
    # to this PC and back
    k.post('connect', {'server': 'laptop'})
    check(wait(lambda: (s := k.state())['status'] == 'on' and s['server']['id'] == 'laptop', 10) and fetch(k) == '127.0.0.1', 'to this PC: sites see home', says(k))
    world.came[:] = [c for c in world.came if c[1] != world.HOME]
    st = k.state()
    check((st['server']['country'], st['server']['by'], st['address']['can_move']) == ('', '', False) and wait(lambda: len(tunnels(k, 'end')) == len(tunnels(k, 'start')), 5), 'its tunnel has ended', st['server'])
    k.post('connect', {'server': 'free'})
    check(there(k, 'FR', 10), 'and back to the free ones', says(k))
    k.stop()


def network():
    """This PC is on no network: no server is to blame."""
    k = knet('free12')
    lib.tell(k, '', 'offline')
    turn_on(k)
    st = k.until('problem', 5)
    check(st and st['why'] == 'This PC is not on a network. knet goes on as soon as it is.' and not tunnels(k, 'start'), 'no network: said at once, no server tried', says(k))
    (k.dir / 'offline').unlink()
    check(there(k, 'FR', 15, NET + '.33.1'), 'on as soon as there is one', says(k))
    # it goes away while on, for longer than anybody waits, and comes back
    n = len(tunnels(k, 'start'))
    lib.tell(k, '', 'offline')
    behave(k, all='dead')
    st = wait(lambda: (s := k.state())['status'] == 'problem' and 'not on a network' in s['why'] and s, 20)
    check(st, 'gone while on: said', says(k))
    time.sleep(4)
    check(len(tunnels(k, 'start')) == n, 'and no other server is tried', len(tunnels(k, 'start')) - n)
    behave(k)
    (k.dir / 'offline').unlink()
    t = time.time()
    check(there(k, 'FR', 10, NET + '.33.1') and len(tunnels(k, 'start')) == n, f'back {time.time() - t:.1f} s after the network, with the same tunnel', says(k))
    k.stop()


PARTS = [unasked, first, country, home, dead, lame, nobody, address, volunteers, the_lists, starts, modes, network]
chosen = sys.argv[1:]
try:
    # see it fail first: a site knows home when it sees it
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://{SITE}:{world.web.server_port}/').read()
    check(len(world.from_home()) == 1, 'a site that is asked from home sees home')
    world.came.clear()
    for part in PARTS:
        if not chosen or part.__name__ in chosen:
            t = time.time()
            print(f'--- {part.__name__}', flush=True)
            part()
            print(f'    {time.time() - t:.0f} s', flush=True)
    check(world.from_home() == [], f'of {len(world.came)} requests at the sites and {len(world.asked)} questions for a name not one came from home', world.from_home()[:5])
finally:
    for x in started:
        x.stop()
    lib.reg_clear()
lib.done()
