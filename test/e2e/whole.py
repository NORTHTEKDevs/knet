# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The packaged program, every mode but the real adapter, and whether what it
says is true. Uses the internet: a few real web sites."""
import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

from common import *
from beside import full_speed   # noqa: E402

sys.path.insert(0, str(ROOT / 'test' / 'link'))
sys.path.insert(0, str(ROOT / 'test' / 'window' / 'page'))
from pump_side import parse, query   # noqa: E402
import knetpage   # noqa: E402
from knetpage import expect   # noqa: E402

SITES = ['https://example.com/', 'https://www.wikipedia.org/', 'https://github.com/']
PAGES = ['home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings']
EDGE = next((p for p in [os.environ.get('KNET_EDGE') or ''] + [os.path.join(os.environ.get(v) or '', r'Microsoft\Edge\Application\msedge.exe') for v in ('ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA')] if os.path.isfile(p)), 'msedge.exe')
expect.set_options(timeout=15000)
knetpage.patience['act'] = 15.0


def say(title):
    print(f'-- {title}', flush=True)


async def ask(what, *more):
    """Beside the window, which goes on meanwhile."""
    return await asyncio.to_thread(what, *more)


def real_sites(k, port):
    say('real sites through the tunnel')
    for url in SITES:
        code, out = curl('--socks5-hostname', f'127.0.0.1:{port}', '-o', os.devnull, '-w', '%{http_code}', url)
        lib.check(code == 0 and out in ('200', '301'), f'SOCKS5 {url}', f'{code} {out}')
    code, out = curl('-x', f'http://127.0.0.1:{port}', '-o', os.devnull, '-w', '%{http_code}', SITES[0])
    lib.check(code == 0 and out == '200', 'HTTP CONNECT', f'{code} {out}')
    code, out = curl('-x', f'http://127.0.0.1:{port}', '-o', os.devnull, '-w', '%{http_code}', 'http://example.com/')
    lib.check(code == 0 and out == '200', 'a plain http:// request', f'{code} {out}')

    say('a real browser through the proxy')
    profile = lib.BUILD / 'browser'
    shutil.rmtree(profile, ignore_errors=True)
    # --do-not-de-elevate: started by a program with administrator rights, Edge otherwise starts itself
    # again without them, and what it prints is lost with the first one
    r = subprocess.run([EDGE, '--headless=new', '--do-not-de-elevate', '--disable-gpu', '--no-first-run', '--disable-background-networking', '--disable-sync', '--disable-features=msImplicitSignin', '--disable-component-update',
                        f'--user-data-dir={profile}', f'--proxy-server=socks5://127.0.0.1:{port}', '--timeout=20000', '--dump-dom', SITES[0]], capture_output=True, timeout=60, creationflags=lib.FLAGS)
    lib.check(b'Example Domain' in r.stdout, 'the browser shows the page', r.stdout[:200])
    seen = lib.wait(lambda: [c for c in (lambda v: v['open'] + v['recent'])(k.get('connections'))
                             if c['host'] == 'example.com' and c['program'].lower() == 'msedge.exe'], 10)
    lib.check(seen and seen[0]['via'] == 'tunnel', 'knet lists it: msedge.exe, example.com, through the tunnel')


def facts(k, port, practice, home):
    """What the program says, against what others see. Gives back a connection that stays open."""
    held = socks(port, 'example.com', 443)
    time.sleep(0.5)
    table = tcp_table()
    mine = {(l, r) for l, r, s, pid in table if pid == k.proc.pid and s == 'ESTABLISHED'}
    theirs = [r for l, r, s, pid in table if pid == practice and s == 'ESTABLISHED' and r.endswith(':443')]
    lib.check(theirs, 'netstat: the server process holds the connection to the site')
    lib.check(not [r for l, r in mine if r.endswith(':443')], 'netstat: knet itself goes to no web site directly')
    lib.check(any(pid == k.proc.pid and s == 'LISTENING' and l == f'127.0.0.1:{port}' for l, r, s, pid in table),
              'netstat: the proxy listens where knet says, on this PC only')
    lib.check(not [l for l, r, s, pid in table if pid in (k.proc.pid, practice) and s == 'LISTENING' and not l.startswith('127.')],
              'netstat: nothing of knet listens for the network')
    through = trace_ip('--socks5-hostname', f'127.0.0.1:{port}')
    lib.check(through == home, 'practice: the site sees the same address with and without knet')
    st = lib.wait(lambda: (s := k.state())['seen']['checked'] and s, 20)
    lib.check(st and st['seen']['tunnel4'] and st['seen']['tunnel4']['ip'] == home, 'the address knet shows is the one the site saw')
    lib.check(st and st['seen']['home4'] and st['seen']['home4']['ip'] == home, 'and so is the home address')
    home6 = curl('https://[2606:4700:4700::1111]/cdn-cgi/trace')[1]
    home6 = next((l[3:] for l in home6.splitlines() if l.startswith('ip=')), '')
    lib.check((st['seen']['home6'] or {}).get('ip', '') == home6, 'the home IPv6 address it shows is the one a site sees (or neither has one)')
    return held


async def in_the_window(k, port, home):
    """knet's own window, without a place on the screen, against the packaged program."""
    say('the window, on the practice server')
    browser = knetpage.Browser()
    context = await browser.new_context(viewport={'width': 1180, 'height': 780})
    page = await context.new_page()
    trouble = []
    page.on('pageerror', lambda e: trouble.append(str(e)))
    page.on('response', lambda r, a: a.status >= 400 and trouble.append(f'{a.status} {r.method} {r.url}'))
    big = page.locator('[data-k=big]')
    try:
        await page.goto(await ask(fresh_url, k))
        await expect(big).to_have_attribute('aria-checked', 'false')
        await big.click()
        lib.check(await ask(k.until, 'on', 20), 'the switch turns knet on', str((await ask(k.state))['why']))
        children = await ask(lib.children, k.proc.pid)
        practice = await ask(lib.command_child, k.proc.pid, '--practice')
        lib.check(practice, 'the practice server is its own child', str(children))
        lib.check(not windows_of({k.proc.pid, practice}), 'still no window')
        lib.check(full_speed(k.proc.pid) and full_speed(practice), 'on battery Windows does not slow down what the traffic goes through')
        await ask(real_sites, k, port)

        say('what Home says, against facts from outside')
        held = await ask(facts, k, port, practice, home)
        await page.wait_for_timeout(2500)
        text = await page.locator('#app').inner_text()
        lib.check('second half is new' not in text, 'no claim of new addresses when none are made')
        lib.check('hides nothing' in text or 'your home' in text.lower(), 'it says that the practice server shows your home')
        print('   Home says: ' + no_addresses(' | '.join(l for l in text.splitlines() if len(l.strip()) > 2))[:700])
        row = next((c for c in (await ask(k.get, 'connections'))['open'] if c['host'] == 'example.com'), None)
        lib.check(row and row['state'] == 'open' and row['via'] == 'tunnel', 'the open connection is listed', str(row and (row['state'], row['via'])))
        lib.check((await ask(k.state))['traffic']['open'] >= 1 and 'example.com' in text, 'and counted and shown')
        held.close()
        lib.check(await ask(lib.wait, lambda: not [c for c in k.get('connections')['open'] if c['host'] == 'example.com'], 70), 'closed: gone from the list')
        lib.check((await ask(k.state))['traffic']['down'] > 1000, 'traffic is counted')

        say('every page')
        for name in PAGES:
            await page.click(f'[data-k="nav:{name}"]')
            await page.wait_for_timeout(1200)
            text = await page.locator('#main').inner_text()
            lib.check(len(text) > 20 and 'did not answer' not in text and not re.search(r'undefined|NaN|\bnull\b|\{\w+\}', text), f'page {name} draws', no_addresses(text)[:200])
        await page.click('[data-k="nav:tools"]')
        for tool in ('leaks', 'ping'):
            await page.click(f'[data-k="tool:{tool}"]')
            if tool == 'ping':
                await page.locator('[data-k=target]').fill('example.com')
            await page.click('[data-k=go]')
            await expect(page.locator('[data-k=result]')).to_be_visible(timeout=60000)
            text = await page.locator(f'[data-k="out:{tool}"]').inner_text()
            lib.check('undefined' not in text and 'null' not in text, f'tool {tool} shows its result', no_addresses(text)[:300])
            if tool == 'leaks':
                lib.check(text.count('This PC is the way out, so sites see your home connection.') == 1 and 'Hidden' not in text, 'leak check: says once that nothing is hidden on the practice server', no_addresses(text)[:300])
            else:
                note = page.locator('[data-k=note-done]')
                lib.check(await note.count() == 1, 'ping: the sentence of the finished tool is shown')
                print('   ' + ' '.join(await note.all_text_contents()))
        await page.click('[data-k="nav:home"]')
        await big.click()
        off = await ask(k.until, 'off')
        lib.check(off and await ask(lib.wait, lambda: not lib.alive(practice), 10) and not lib.listening(port), 'off: practice server ended, proxy closed')
        await page.wait_for_timeout(1500)
        lib.check(not trouble, 'no question was refused and nothing went wrong in the window', '\n'.join(trouble[:10]))
    finally:
        await context.close()
        await browser.close()


lib.reg_clear()
helper = lib.BUILD / 'helper.bat'
helper.write_text(f'@"{sys.executable}" -I "{HERE / "helper.py"}" %*\n')
pump = lib.BUILD / 'pump.cmd'
pump.write_text(f'@"{lib.EXE}" %*\n')
server = harness = None
k = lib.Knet('whole', env={'KNET_HELPER': str(helper)})
try:
    say('the program')
    data = lib.EXE.read_bytes()
    pe = int.from_bytes(data[0x3C:0x40], 'little')
    lib.check(int.from_bytes(data[pe + 92:pe + 94], 'little') == 2, 'knet.exe is a program without a console')
    lib.check(not windows_of({k.proc.pid}), 'no window on the screen', str(windows_of({k.proc.pid})))
    port = lib.free_port()
    k.put('settings', {'proxy_port': port, 'mode': 'apps'})
    home = trace_ip()
    lib.check(home, 'the test site answers without knet')
    st = k.state()
    lib.check(st['status'] == 'off' and not st['proxy']['listening'] and not lib.listening(port), 'off: says off, nothing listens on the proxy port', str(st['proxy']))

    asyncio.run(in_the_window(k, port, home))

    say('"it never writes down which sites or programs you used"')
    found = [f'{f.name}: {w}' for f in k.dir.rglob('*') if f.is_file() and f.suffix != '.log'
             for w in (b'wikipedia', b'github.com', b'msedge', b'curl.exe') if w in f.read_bytes()]
    events = json.dumps(k.get('events?after=0'))
    lib.check(not found and not [w for w in ('wikipedia', 'github', 'example.com', 'msedge') if w in events], 'no site or program in the files or the events', str(found[:5]))

    say('mode browsers (test registry key)')
    before = {'ProxyEnable': 0, 'ProxyOverride': 'keep.me'}
    lib.reg_set('Internet', before)
    k.post('connect', {'mode': 'browsers'})
    lib.check(k.until('on', 20), 'on', k.state()['why'])
    inet = lib.reg('Internet')
    lib.check(inet.get('ProxyEnable') == 1 and inet.get('ProxyServer') == f'127.0.0.1:{port}', 'the registry points at knet', str(inet))
    k.post('disconnect')
    lib.check(k.until('off') and lib.wait(lambda: lib.reg('Internet') == before, 10), 'off: exactly what was there before', str(lib.reg('Internet')))

    say('mode everything: fake helper, packet harness, knet.exe as the packet process')
    server = OwnServer('srv-whole')
    k.put('settings', {'dns': 'server', 'choice': 'server'})
    added = k.post('servers/pair', {'code': server.code, 'name': 'Test box'})
    lib.check(added['chosen'], 'paired while off: chosen')
    k.post('connect', {'mode': 'everything', 'server': added['id']})
    lib.check(k.until('on', 30), 'on', k.state()['why'])
    s = k.state()
    lib.check({x: s['protection'][x] for x in ('helper', 'kill_switch', 'blocking')} == {'helper': 'on', 'kill_switch': True, 'blocking': False} and not s['proxy']['listening'] and not lib.listening(port),
              'the state says helper on, kill switch, no proxy, and no proxy port is open', str((s['protection'], s['proxy'])))
    started = [l for l in (k.dir / 'helper.log').read_text().splitlines() if l.startswith('started')][-1].split()
    exe = HERE / 'harness' / 'target' / 'release' / 'linkharness.exe'
    harness = subprocess.Popen([str(exe), str(pump), started[-2], started[-1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=lib.FLAGS)

    def ask(line):
        harness.stdin.write(line + '\n')
        harness.stdin.flush()
        return harness.stdout.readline().strip()

    def lookup(name, qid):
        r = ask('dns ' + query(name, 1, qid).hex())
        return parse(bytes.fromhex(r)) if r not in ('', 'none') else None

    a = lookup('www.wikipedia.org', 11)
    lib.check(a and a[4] and any(t == 1 for t, _ in a[4]), 'DNS through the tunnel answers', str(a))
    ip = socket.inet_ntoa([d for t, d in a[4] if t == 1][-1])
    r = ask(f'get {ip}:80 www.wikipedia.org')
    lib.check(r.startswith('HTTP/1.1 '), 'a real site through adapter side, packet process, link and tunnel', r)
    packets = [p for p, name in lib.children(harness.pid) if name.lower() == 'knet.exe']
    lib.check(packets and all(full_speed(p) for p in packets), 'nor the packet process', str(packets))
    rows = (lambda v: v['open'] + v['recent'])(k.get('connections'))
    lib.check(any(c['via'] == 'tunnel' and c['port'] == 80 for c in rows), 'and knet lists it as tunnel', str([(c['via'], c['port'], c['state']) for c in rows[:5]]))
    k.put('settings', {'choice': 'site'})
    time.sleep(1)
    a = lookup('www.google.com', 12)
    lib.check(a and a[1] == 0 and not a[4], 'generated addresses in use: a name with IPv6 gets an empty IPv4 answer', str(a))
    k.put('settings', {'choice': 'server'})
    time.sleep(1)
    a = lookup('www.google.com', 13)
    lib.check(a and any(t == 1 for t, _ in a[4]), 'choice "server" again: IPv4 answers are back', str(a))
    harness.stdin.close()
    harness.wait(10)
    k.post('disconnect')
    lib.check(k.until('off') and lib.wait(lambda: 'heard down' in (k.dir / 'helper.log').read_text(), 10), 'off: the helper is told down')

    say('the end')
    pids = [p for p, _ in lib.children(k.proc.pid)]
    k.post('quit')
    k.proc.wait(30)
    lib.check(k.proc.returncode == 0 and lib.wait(lambda: not any(lib.alive(p) for p in pids), 10), 'quit: knet and everything it started ended')
    lib.check(not (k.dir / 'run.json').exists(), 'run.json is gone')
finally:
    if harness and harness.poll() is None:
        # the harness goes first by itself, so that it ends its packet process
        harness.stdin.close()
        try:
            harness.wait(5)
        except subprocess.TimeoutExpired:
            for pid, _ in lib.children(harness.pid):
                subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, creationflags=lib.FLAGS)
            harness.kill()
    k.stop()
    if server:
        server.stop()
    lib.reg_clear()
lib.done()
