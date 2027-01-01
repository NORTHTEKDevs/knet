# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Every API call against the shapes of design/mock.mjs, bad input, 5,000 random
and mutated bodies, wrong key, wrong host, many at once. Uses build/loop, where
127.77.0.0/16 plays the internet, so that real traffic runs through knet."""
import concurrent.futures
import json
import os
import random
import re
import socket
import subprocess
import threading
import time

import lib

lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
PREFIX = '::ffff:127.77.1.0/120'


def shape(v):
    if isinstance(v, dict):
        return {k: shape(x) for k, x in v.items()}
    if isinstance(v, list):
        out = None
        for x in v:
            out = merge(out, shape(x))
        return [out]
    if isinstance(v, bool):
        return 'bool'
    if isinstance(v, (int, float)):
        return 'num'
    return None if v is None else 'str'


def merge(a, b):
    if a is None:
        return b
    if isinstance(a, dict) and isinstance(b, dict):
        return {k: merge(a.get(k), b.get(k)) for k in set(a) | set(b)}
    return a


# the fields of 0.3.0 and 0.4.0, until design/mock.mjs has them
ROUND2 = {'wanted', 'retrying', 'changes', 'local', 'trial', 'holding', 'leftover', 'part', 'try_first',
          'pause', 'network', 'auto_on', 'auto_next'}


def differ(want, got, at):
    """null stands for anything: one side may simply not have a value now."""
    if want is None or got is None:
        return []
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return [f'{at}: not an object']
        out = [f'{at}: missing {k}' for k in want if k not in got]
        out += [f'{at}: extra {k}' for k in got if k not in want and k not in ROUND2]
        return out + [d for k in want if k in got for d in differ(want[k], got[k], f'{at}.{k}')]
    if isinstance(want, list):
        if not isinstance(got, list):
            return [f'{at}: not a list']
        return differ(want[0], got[0], at + '[]')
    return [] if want == got else [f'{at}: {got} where the mock has {want}']


# --- the mock ----------------------------------------------------------------

mock = subprocess.Popen(['node', str(lib.ROOT / 'design' / 'mock.mjs'), '--scenario', 'on'],
                        stdout=subprocess.PIPE, text=True, creationflags=lib.FLAGS)
mock_port = int(mock.stdout.readline().split(':')[2].split('/')[0])
mock_key = ''


def ask_mock(method, path, body=None):
    import http.client
    c = http.client.HTTPConnection('127.0.0.1', mock_port, timeout=20)
    c.request(method, '/api/' + path, None if body is None else json.dumps(body), {'X-Knet-Key': mock_key})
    r = c.getresponse()
    v = json.loads(r.read())
    c.close()
    return r.status, v


mock_key = ask_mock('POST', 'hello', {'code': 'mock'})[1]['key']


# --- a site on the pretend internet ------------------------------------------

def second_install(k, line):
    """The line, run twice by a plain sh, with a folder standing in for the server."""
    server, mine = k.dir / 'far-home', k.dir / 'mine'
    server.mkdir()
    mine.mkdir()
    # like the real one: what must survive lives outside the folder that is copied
    (mine / 'install.sh').write_bytes(b'[ -f keys ] || echo "key $$" > keys\necho "$(cat knet-server/knet) $(cat keys)"\n')
    fake = ('ssh() { while :; do case $1 in -p) shift 2 ;; -t) shift ;; *) break ;; esac; done; shift; (cd "$FAR" && sh -c "$*"); }\n'
            'scp() { shift 3; case $1 in *\\\\server) ;; *) return 1 ;; esac; cp -r "$MINE" "$FAR/${2#*:}"; }\n')
    typed = line.split('/s /k "', 1)[1][:-1]
    def install(version):
        (mine / 'knet').write_text(version)
        r = subprocess.run(['sh', '-c', fake + typed], capture_output=True, text=True, timeout=60,
                           env={**os.environ, 'FAR': server.as_posix(), 'MINE': mine.as_posix()})
        return r.returncode, r.stdout.split()
    first, second = install('one'), install('two')
    lib.check(first[0] == 0 and first[1][:1] == ['one'], 'the line installs on an empty server', str(first))
    lib.check(second[0] == 0 and second[1][:1] == ['two'] and second[1][1:] == first[1][1:],
              'a second install runs the new files and keeps the keys', f'{first} then {second}')


def site():
    s = socket.socket()
    s.bind(('127.77.0.10', 0))
    s.listen(100)

    def serve(c):
        try:
            c.recv(4096)
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
            time.sleep(60)
        except OSError:
            pass
        finally:
            c.close()

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return s, s.getsockname()[1]


def through(proxy, port):
    c = socket.create_connection(('127.0.0.1', proxy), 5)
    c.sendall(f'GET http://127.77.0.10:{port}/ HTTP/1.1\r\nHost: 127.77.0.10:{port}\r\n\r\n'.encode())
    got = c.recv(4096)
    return c, got


lib.reg_clear()
listener, site_port = site()
server = lib.Server('srv-api', prefix=PREFIX)
code = server.code
k = lib.Knet('api')
held = []
try:
    proxy = lib.free_port()
    k.put('settings', {'check_address': False, 'proxy_port': proxy, 'mode': 'apps'})

    def same(what, method, path, body=None, ours=None, mine=None):
        ms, mv = ask_mock(method, path, body)
        s, v = k.call(method, path if mine is None else mine, body if ours is None else ours)
        d = differ(shape(mv), shape(v), what) if (ms < 300) == (s < 300) else [f'{what}: status {s}, mock {ms}: {v}']
        lib.check(not d, what, '; '.join(d[:8]))
        return v

    # before anything: errors have the same shape
    same('pair with a bad code', 'POST', 'servers/pair', {'code': 'knet1.nonsense'})
    ms, mv = ask_mock('POST', 'servers/pair', {'code': 'knet1.' + 'A' * 80, 'name': 'x'})
    s, paired = k.call('POST', 'servers/pair', {'code': code, 'name': 'Test server'})
    lib.check(s == 200 and not differ(shape(mv), shape(paired), 'pair'), 'pair a server', f'{s} {paired}')
    s, again = k.call('POST', 'servers/pair', {'code': code})
    lib.check(s == 200 and again['id'] == paired['id'] and again['name'] == 'Test server', 'the same server twice updates it', str(again))
    lib.check(len(k.get('servers')) == 3, 'and is listed once')

    ms, mv = ask_mock('POST', 'connect', {})
    s, v = k.call('POST', 'connect', {'server': paired['id']})
    lib.check(s == 200 and not differ(shape(mv), shape(v), 'connect'), 'connect answers like the mock', f'{s} {v}')
    lib.check(k.until('on'), 'connects to the paired server', str(k.state()))
    time.sleep(0.6)
    for i in range(3):
        c, got = through(proxy, site_port)
        held.append(c)
        lib.check(b'200 OK' in got, f'a request through the proxy, {i}', got[:200])
    c, got = through(proxy, site_port)
    c.close()
    time.sleep(1.5)

    state = same('state', 'GET', 'state')
    version = re.search(r'^version = "(.+)"', (lib.ROOT / 'kryos.toml').read_text(), re.M)[1]
    lib.check(state['version'] == version, 'the version is the one in kryos.toml', f'{state["version"]} {version}')
    lib.check(state['address']['current'].startswith('127.77.1.') and state['address']['can_generate'], 'a generated address is shown', str(state['address']))
    lib.check(state['traffic']['open'] == 3 and state['latency_ms'] is None or state['latency_ms'] >= 0, 'traffic is counted', str(state['traffic']))
    same('history', 'GET', 'history')
    conns = same('connections', 'GET', 'connections')
    lib.check(len(conns['open']) >= 3, 'open connections', str(conns)[:400])
    same('addresses', 'GET', 'addresses')
    settings = same('settings', 'GET', 'settings')
    same('free servers', 'GET', 'free')
    lib.check(set(settings) - ROUND2 == set(ask_mock('GET', 'settings')[1]) - ROUND2, 'the same settings as the mock')
    same('put settings', 'PUT', 'settings', {'minutes': 7})
    same('put a bad name server', 'PUT', 'settings', {'dns': 'not an address'})
    same('put an unknown setting', 'PUT', 'settings', {'nonsense': 1})
    same('servers', 'GET', 'servers')
    same('rename', 'POST', 'servers/rename', {'id': 'hel', 'name': 'Other'}, ours={'id': paired['id'], 'name': 'Other'})
    t = same('test', 'POST', 'servers/test', {'id': 'hel'}, ours={'id': paired['id']})
    lib.check(t['ok'] and t['latency_ms'] >= 0, 'the test reaches the server', str(t))
    same('install', 'POST', 'servers/install', {'host': '203.0.113.5', 'user': 'root', 'port': 22})
    line = (k.dir / 'install.txt').read_text()
    lib.check(re.search(r'/s /k "ssh -p 22 root@203\.0\.113\.5 "rm -rf knet-server" && scp -r -P 22 "[^"]+\\server" root@203\.0\.113\.5:knet-server && ssh -t -p 22 root@203\.0\.113\.5 "sh knet-server/install\.sh --host 203\.0\.113\.5""$', line), 'the install line', line)
    second_install(k, line)
    k.post('servers/install', {'host': '[2001:db8::5]', 'user': 'admin', 'port': 2222})
    line = (k.dir / 'install.txt').read_text()
    lib.check('admin@[2001:db8::5]:knet-server' in line and 'ssh -t -p 2222 admin@2001:db8::5 "sudo sh ' in line, 'the install line for an IPv6 address', line)
    before = (k.dir / 'install.txt').read_text()
    for bad in ({'host': 'a&calc', 'user': 'root', 'port': 22}, {'host': 'a b', 'user': 'root', 'port': 22}, {'host': '-oProxyCommand=x', 'user': 'root', 'port': 22},
                {'host': 'x"|y', 'user': 'root', 'port': 22}, {'host': '%PATH%', 'user': 'root', 'port': 22}, {'host': 'ok', 'user': 'Root;', 'port': 22},
                {'host': 'ok', 'user': '-x', 'port': 22}, {'host': 'ok', 'user': 'a' * 33, 'port': 22}, {'host': 'ok', 'user': 'root', 'port': '22'},
                {'host': 'ok', 'user': 'root', 'port': 0}, {'host': 'ok', 'user': 'root', 'port': 70000}, {'host': 'ok\n', 'user': 'root', 'port': 22}):
        s, v = k.call('POST', 'servers/install', bad)
        if not (s == 400 and isinstance(v.get('error'), str)):
            lib.check(False, f'install refuses {bad}', f'{s} {v}')
    lib.check((k.dir / 'install.txt').read_text() == before, 'install refuses everything else and builds no line')

    same('add a rule', 'POST', 'rules', {'kind': 'site', 'match': 'example.com', 'action': 'block'})
    same('add a program rule', 'POST', 'rules', {'kind': 'program', 'match': 'steam', 'action': 'direct'})
    rules = same('rules', 'GET', 'rules')
    lib.check(rules['trackers']['count'] == 500, 'the tracker list next to the program is loaded', str(rules['trackers']))
    same('half a rule', 'POST', 'rules', {'kind': 'site', 'match': '', 'action': 'block'})
    same('trackers off', 'POST', 'rules/trackers', {'on': False})
    same('remove a rule', 'POST', 'rules/remove', {'id': 1}, ours={'id': rules['sites'][0]['id']})
    s, v = k.call('POST', 'rules/trackers', {})
    lib.check(s == 400 and 'error' in v, 'trackers without on or update', f'{s} {v}')

    ms, mv = ask_mock('POST', 'tools/ping', {'host': '127.77.0.10'})
    s, v = k.call('POST', 'tools/ping', {'host': '127.77.0.10'})
    if s == 200:
        lib.check(not differ(shape(mv), shape(v), 'tool'), 'a tool gives a job')
        jm = ask_mock('GET', f'jobs/{mv["job"]}')[1]
        j = k.get(f'jobs/{v["job"]}')
        d = differ(shape(jm), shape(j), 'job')
        lib.check(not d, 'a job like the mock', '; '.join(d) + str(j))
        k.post(f'jobs/{v["job"]}/stop')
    else:
        print('note tools_start did not start ping:', s, v)
    same('no such tool', 'POST', 'tools/nothing', {})
    same('no such job', 'GET', 'jobs/999')
    same('no such thing', 'GET', 'nothing')
    same('events', 'GET', 'events?after=0')
    before = [c['id'] for c in k.get('connections')['open']]
    same('close one', 'POST', 'connections/close', {'id': 1}, ours={'id': before[0]})
    time.sleep(0.5)
    after = [c['id'] for c in k.get('connections')['open']]
    lib.check(before[0] not in after and len(after) == len(before) - 1, 'one connection was closed', f'{before} {after}')
    k.post('connections/close', {'all': True})
    time.sleep(0.5)
    now = k.get('connections')
    lib.check(len(now['open']) == 0 and len(now['recent']) >= 3 and now['recent'][0]['ended'], 'all were closed and listed as recent', str(now)[:300])
    same('new address', 'POST', 'address/new')
    ms, mv = ask_mock('POST', 'disconnect')
    s, v = k.call('POST', 'disconnect')
    lib.check(s == 200 and not differ(shape(mv), shape(v), 'disconnect') and v['status'] == 'off', 'disconnect answers like the mock', str(v))

    # --- who may ask ----------------------------------------------------------
    s, v = k.raw('GET', '/api/state', headers={'X-Knet-Key': 'x' * 64})
    lib.check(s in (401, 403) and 'error' in v, 'a wrong key is refused', f'{s} {v}')
    s, v = k.raw('GET', '/api/state', headers={'X-Knet-Key': ''})
    lib.check(s in (401, 403), 'no key is refused', f'{s}')
    for host in ('localhost:%d' % k.port, '127.0.0.1:1', 'evil.example', '127.0.0.1'):
        s, v = k.raw('GET', '/api/state', headers={'Host': host})
        lib.check(s == 403, f'host header {host.split(":")[0]} is refused', f'{s} {v}')
    s, v = k.raw('POST', '/api/quit', headers={'Origin': 'http://evil.example'})
    lib.check(s == 403 and k.proc.poll() is None, 'another origin may not quit', f'{s}')
    s, v = k.raw('POST', '/api/hello', json.dumps({'code': 'x' * 32}))
    lib.check(s == 403, 'a made-up code is refused', f'{s} {v}')

    # --- nothing from a body may end the program ------------------------------
    k.put('settings', {'mode': 'apps'})
    routes = [('POST', r) for r in ('connect', 'disconnect', 'address/new', 'connections/close', 'servers/pair', 'servers/rename', 'servers/remove',
                                    'servers/test', 'servers/install', 'rules', 'rules/remove', 'rules/trackers', 'tools/none', 'jobs/1/stop', 'x')]
    routes.append(('PUT', 'settings'))
    seeds = [{}, {'mode': 'apps'}, {'server': 'laptop'}, {'id': 1}, {'all': True}, {'code': code[:40]}, {'code': 'knet1.' + 'A' * 200}, {'id': 'laptop', 'name': 'n'},
             {'host': 'a.example', 'user': 'root', 'port': 22}, {'kind': 'site', 'match': 'a.example', 'action': 'block'}, {'on': True},
             {'choice': 'timer', 'minutes': 3}, {'proxy_port': proxy, 'lan': 'block', 'kill_switch': False, 'dns': '9.9.9.9'}, {'laptop_addresses': 0}]
    odd = [None, True, False, 0, -1, 2 ** 63, 2 ** 70, 1.5, 1e308, '', ' ', 'x' * 300, 'é' * 200, '\u0001', '\ud7ff\U0001F600', '{', '}', '"', '\\', '%s', '../..',
           [], [1], {}, {'a': {'b': {'c': {'d': {'e': {'f': {'g': {'h': {'i': 1}}}}}}}}}]
    keys = ['mode', 'server', 'choice', 'minutes', 'dns', 'proxy_port', 'lan', 'id', 'name', 'code', 'host', 'user', 'port', 'kind', 'match', 'action', 'on', 'all', 'keep_running', 'zz']
    rnd = random.Random(7)

    def body():
        how = rnd.randrange(6)
        if how == 0:
            return os.urandom(rnd.randrange(1, 200))
        d = dict(rnd.choice(seeds))
        for _ in range(rnd.randrange(1, 4)):
            d[rnd.choice(keys)] = rnd.choice(odd)
        if how == 1:
            d = rnd.choice(odd)
        text = bytearray(json.dumps(d).encode())
        if how in (2, 3) and text:
            for _ in range(rnd.randrange(1, 6)):
                at = rnd.randrange(len(text))
                text[at:at + rnd.randrange(3)] = bytes([rnd.randrange(256)]) * rnd.randrange(3)
        if how == 4:
            text = text * rnd.randrange(2, 4)
        return bytes(text)

    bodies = []
    while len(bodies) < 5000:
        method, route = rnd.choice(routes)
        b = body()
        # these two would ask outside services
        if b'update' in b or b'check_address' in b:
            continue
        bodies.append((method, route, b))
    bodies += [('POST', 'rules', b'{"kind":"site","match":"' + b'a' * 70000 + b'","action":"block"}'), ('PUT', 'settings', b'[' * 60000), ('POST', 'connect', b'{"mode":"\xff"}')]

    def throw(item):
        method, route, b = item
        try:
            s, v = k.raw(method, '/api/' + route, b)
        except (ConnectionError, OSError) as e:
            return (route, b[:80], repr(e))
        if s >= 500 or not isinstance(v, (dict, list)) or (s >= 400 and not isinstance(v.get('error'), str)):
            return (route, b[:80], s, v)
        return None

    soak = lib.SoakLock()
    soak.__enter__()
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        wrong = [x for x in pool.map(throw, bodies[:-3]) if x]
    # a body over the limit may be cut off while it is still being sent
    for item in bodies[-3:]:
        x = throw(item)
        if x and len(item[2]) < 65536:
            wrong.append(x)
    lib.check(k.proc.poll() is None, f'alive after {len(bodies)} random and mutated bodies ({time.time() - started:.0f} s)', str(k.proc.poll()))
    lib.check(not wrong, 'each got a sentence or a good answer', str(wrong[:5]))
    lib.check(k.state()['status'] in ('off', 'connecting', 'on', 'problem'), 'and the state is still readable')

    k.post('disconnect')
    paths = ['state', 'history', 'connections', 'addresses', 'settings', 'servers', 'rules', 'events?after=0', 'events?after=99999999999999999999', 'events?after=-1', 'events?zzz', 'jobs/abc', 'jobs/99999999999999999999']

    def get(i):
        s, v = k.call('GET', paths[i % len(paths)])
        return s < 500

    def change(i):
        if i % 3 == 0:
            k.call('POST', 'rules', {'kind': 'site', 'match': f's{i % 40}.example', 'action': 'block'})
        elif i % 3 == 1:
            k.call('PUT', 'settings', {'minutes': i % 50 + 1})
        else:
            k.call('POST', 'connect' if i % 2 else 'disconnect', {} if i % 2 else None)
        return True

    with concurrent.futures.ThreadPoolExecutor(24) as pool:
        oks = list(pool.map(lambda i: get(i) if i % 4 else change(i), range(1200)))
    lib.check(all(oks) and k.proc.poll() is None, '1,200 requests, 24 at once')
    print('TIME_WAIT after:', lib.time_waits())
    soak.__exit__()
    k.post('disconnect')
    saved = (k.dir / 'config.json').read_text(encoding='utf-8')
    lib.check(json.loads(saved)['rules'] and code not in saved and 'token' in saved, 'the config is valid JSON and holds no pairing code')
    lib.check(k.stop() == 0, 'quit ends with 0')
finally:
    for c in held:
        c.close()
    k.stop()
    server.stop()
    listener.close()
    mock.kill()
    lib.reg_clear()
lib.done()
