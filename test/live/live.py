# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The first real run of mode everything, with "This PC" as the way out.

    python -u test/live/live.py [--exe <knet.exe>] [--only trial,kill,...] [--dry]

Run it in a PowerShell window of the PC's own user, without administrator
rights. It needs nothing from whoever started it: everything it sees is also
written to test/live/live.log as it happens. Windows asks once; the user has to
click Yes. Every stage is a trial of one minute, so a mistake undoes itself.
Data goes to a folder of its own (KNET_TEST), the user's settings are not
touched. --dry uses the stand-in helper: nothing on the PC is changed (Wi-Fi
and the device search are left alone), only the script itself is tried.

No address, name of a network or name of the user goes into what it prints."""
import argparse
import ipaddress
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time
import traceback

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'app'))
import lib   # noqa: E402

ORDER = 'trial,kill,lost,addresses,wifi,keep,killed'     # killed last: it needs a new Windows question after it
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=str(ROOT / 'dist' / 'knet' / 'knet.exe'))
ap.add_argument('--only', default=ORDER)
ap.add_argument('--dry', action='store_true')
a = ap.parse_args()
stages = [s for s in ORDER.split(',') if s in a.only.split(',')]


# --- what is printed: to the screen and to live.log, without anything private

SECRETS = [x for x in (os.environ.get('USERNAME'), os.environ.get('COMPUTERNAME')) if x and len(x) > 2]
OURS = ('1.1.1.1', '8.8.8.8', '0.0.0.0', '127.0.0.1', '162.159.200.1', '2606:4700:4700::1111', '::', '::1')
OUR_NETS = [ipaddress.ip_network(n) for n in ('10.99.0.0/24', 'fd6b:6e65:7400::/64')]


def hidden_address(m):
    try:
        ip = ipaddress.ip_address(m[0])
    except ValueError:
        return m[0]
    if m[0] in OURS or any(ip in n for n in OUR_NETS if n.version == ip.version):
        return m[0]
    return '<ipv4>' if ip.version == 4 else '<ipv6>'


def scrub(text):
    text = re.sub(r'(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b', '<mac>', text)
    text = re.sub(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', hidden_address, text)
    text = re.sub(r'(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])', hidden_address, text)
    for s in SECRETS:
        text = re.sub(re.escape(s), '<private>', text, flags=re.I)
    return text


class Out:
    def __init__(self, screen):
        self.screen, self.half = screen, ''
        self.file = open(HERE / 'live.log', 'a', encoding='utf-8')

    def write(self, text):
        self.half += text
        while '\n' in self.half:
            line, self.half = self.half.split('\n', 1)
            line = scrub(line)
            self.file.write(time.strftime('%H:%M:%S ') + line + '\n')
            self.file.flush()
            try:
                self.screen.write(line + '\n')
                self.screen.flush()
            except (OSError, ValueError):
                pass                     # whoever listened is gone; the file has it
        return len(text)

    def flush(self):
        pass


sys.stdout = sys.stderr = Out(sys.__stdout__)

lib.EXE = pathlib.Path(a.exe)
lib.BUILD = HERE / 'build'
lib.BUILD.mkdir(exist_ok=True)
check, say = lib.check, lambda *w: print('    ', *w, flush=True)


def ps(command, limit=30):
    r = subprocess.run(['powershell', '-NoProfile', '-Command', command], capture_output=True, text=True, creationflags=lib.FLAGS, timeout=limit)
    return r.stdout.strip()


def rows(d):
    return [] if d is None else d if isinstance(d, list) else [d]


LOOK = r"""$ErrorActionPreference='SilentlyContinue'
@{ adapters=@(Get-NetAdapter | Select Name,Status)
   ways=@(Get-NetRoute -DestinationPrefix 0.0.0.0/0,::/0 | Select InterfaceAlias,DestinationPrefix,NextHop)
   hosts=@(Get-NetRoute | ? { $_.DestinationPrefix -match '/(32|128)$' -and $_.NextHop -notin '0.0.0.0','::' } | Select InterfaceAlias,DestinationPrefix)
   names=@(Get-DnsClientServerAddress | Select InterfaceAlias,ServerAddresses)
   made=@(Get-NetIPAddress -PrefixOrigin Manual -AddressFamily IPv6 | Select IPAddress)
   firewall=@(Get-NetFirewallRule -DisplayName knet | Select Name).Count } | ConvertTo-Json -Compress -Depth 4"""


def look():
    """What Windows uses now: adapters, ways out, name servers, addresses."""
    d = json.loads(ps(LOOK))
    return {
        'adapters': sorted((r['Name'], r['Status']) for r in rows(d['adapters'])),
        'ways': sorted((r['InterfaceAlias'], r['DestinationPrefix'], r['NextHop']) for r in rows(d['ways'])),
        'hosts': sorted((r['InterfaceAlias'], r['DestinationPrefix']) for r in rows(d['hosts'])),
        'names': sorted((r['InterfaceAlias'], str(r['ServerAddresses'])) for r in rows(d['names'])),
        'made': sorted(r['IPAddress'] for r in rows(d['made'])),
        'firewall': d['firewall'],
    }


def real_adapter():
    """(name, IPv4, IPv6 or '', router) of the adapter that has the internet."""
    d = json.loads(ps(r"""$r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | ? InterfaceAlias -ne knet | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select -First 1
@{ card=$r.InterfaceAlias; router=$r.NextHop
   four=(Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 | Select -First 1).IPAddress
   six=(Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ? { $_.IPAddress -match '^[23]' -and $_.AddressState -eq 'Preferred' } | Select -First 1).IPAddress } | ConvertTo-Json -Compress"""))
    return d['card'], d['four'], d['six'] or '', d['router']


def knet_processes():
    r = subprocess.run(['tasklist', '/NH', '/FO', 'CSV', '/FI', 'IMAGENAME eq knet.exe'], capture_output=True, text=True, creationflags=lib.FLAGS)
    return {int(x.split('","')[1]) for x in r.stdout.splitlines() if x.lower().startswith('"knet.exe"')}


def curl(*args, limit=6):
    t = time.time()
    r = subprocess.run(['curl', '-s', '-g', '-m', str(limit), *args], capture_output=True, text=True, creationflags=lib.FLAGS, encoding='utf-8', errors='replace')
    return r.returncode, r.stdout, time.time() - t


def seen(*args, limit=6):
    """The address a site saw, or '' when nothing came back."""
    code, out, _ = curl(*args, limit=limit)
    m = re.search(r'^ip=(\S+)', out, re.M)
    return m[1] if m else ''


FOUR = 'https://1.1.1.1/cdn-cgi/trace'
SIX = 'https://[2606:4700:4700::1111]/cdn-cgi/trace'
NAME = 'https://www.cloudflare.com/cdn-cgi/trace'
NTP = ('162.159.200.1', 123)


def same_net(one, two):
    """Same IPv4 address, or the same IPv6 /64."""
    if ':' in one and ':' in two:
        n = lambda t: int(ipaddress.IPv6Address(t)) >> 64
        return n(one) == n(two)
    return one == two


# --- UDP, from an ordinary program -------------------------------------------

def ask_udp(s, data):
    try:
        s.send(data)
        return s.recv(2048)
    except OSError:
        return b''


def udp(to, data, limit=3, tries=2):
    """The answer to one datagram, b'' when none came."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(limit)
        try:
            s.connect(to)
        except OSError:
            return b''
        for _ in range(tries):
            r = ask_udp(s, data)
            if r:
                return r
    return b''


def ntp():
    return len(udp(NTP, b'\x1b' + bytes(47))) >= 48


def stun():
    """The IPv4 address a STUN server saw, '' for none."""
    try:
        to = socket.getaddrinfo('stun.cloudflare.com', 3478, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    except OSError:
        return ''
    r = udp(to, bytes.fromhex('000100002112a442') + os.urandom(12))
    at = 20
    while at + 8 <= len(r):
        kind, n = int.from_bytes(r[at:at + 2], 'big'), int.from_bytes(r[at + 2:at + 4], 'big')
        if kind == 0x20 and n == 8:
            return str(ipaddress.IPv4Address(int.from_bytes(r[at + 8:at + 12], 'big') ^ 0x2112A442))
        at += 4 + (n + 3) // 4 * 4
    return ''


def http3():
    """True when a QUIC server answers on UDP 443: an unknown version makes it
    send its list of versions back."""
    p = b'\xc0\x1a\x2a\x3a\x4a\x08' + os.urandom(8) + b'\x08' + os.urandom(8)
    return udp(('1.1.1.1', 443), p + bytes(1200 - len(p)))[1:5] == bytes(4)


# --- connections that were open before knet was turned on ---------------------

class Open:
    """A TCP connection and a UDP socket in use before knet is on."""

    def __init__(self):
        self.t = socket.create_connection(('1.1.1.1', 80), timeout=5)
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.settimeout(3)
        self.u.connect(NTP)

    def tcp(self):
        try:
            self.t.settimeout(4)
            self.t.sendall(b'HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n')
            got = b''
            while b'\r\n\r\n' not in got:
                d = self.t.recv(4096)
                if not d:
                    return 'closed by the other side'
                got += d
            return 'answered'
        except socket.timeout:
            return 'silent'
        except OSError:
            return 'refused'

    def udp(self):
        return 'answered' if ask_udp(self.u, b'\x1b' + bytes(47)) else 'silent'

    def close(self):
        self.t.close()
        self.u.close()


def browser():
    """The address a site saw from a headless Edge, with its own name lookups."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch(channel='msedge', headless=True, args=['--disable-gpu', '--disable-gpu-compositing'])
            try:
                page = b.new_page()
                page.goto(NAME, timeout=8000)
                m = re.search(r'^ip=(\S+)', page.inner_text('body'), re.M)
                return m[1] if m else ''
            finally:
                b.close()
    except Exception as e:
        return 'error: ' + str(e).split('\n')[0][:120]


def devices():
    """What "who is on my Wi-Fi" finds, as a set. Only its size is ever printed."""
    job = k.post('tools/devices', {})['job']
    j = lib.wait(lambda: (x := k.get(f'jobs/{job}'))['state'] != 'running' and x, 40, 0.5)
    if not check(bool(j) and j['state'] == 'done', 'the device search finishes', j and j['says']):
        return set()
    return {d['address'] for d in j['result']['devices']}


# --- Wi-Fi off and on --------------------------------------------------------

def wifi_profile():
    r = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'], capture_output=True, text=True, creationflags=lib.FLAGS, errors='replace')
    m = re.search(r'^\s*Profile\s*:\s*(.+?)\s*$', r.stdout, re.M)
    return m[1] if m else ''


def wifi(profile, on):
    args = ['connect', f'name={profile}', f'interface={card}'] if on else ['disconnect', f'interface={card}']
    r = subprocess.run(['netsh', 'wlan', *args], capture_output=True, text=True, creationflags=lib.FLAGS, errors='replace')
    return r.returncode == 0


def wifi_safety(profile):
    """A process of its own that connects again, even when this script is gone."""
    code = ('import subprocess,sys,time\n'
            'for wait in (25, 20, 30):\n'
            '    time.sleep(wait)\n'
            '    subprocess.run(["netsh","wlan","connect","name="+sys.argv[1],"interface="+sys.argv[2]], creationflags=0x08000000)\n')
    return subprocess.Popen([sys.executable, '-c', code, profile, card], creationflags=lib.FLAGS | subprocess.CREATE_NEW_PROCESS_GROUP,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)


# -----------------------------------------------------------------------------

print('=== live test', time.strftime('%Y-%m-%d'), 'dry' if a.dry else 'REAL', stages, flush=True)
if not a.dry:
    if not check(not knet_processes(), 'no knet is running (quit it first)'):
        lib.done()
before = look()
card, home4, home6, router = real_adapter()
SECRETS += [x for x in (wifi_profile(),) if x]
out4, out6 = seen(FOUR), seen(SIX)
say('adapter with the internet:', card, '| IPv6 there:', bool(home6), '| IPv4 works:', bool(out4), '| IPv6 works:', bool(out6))
if not check(bool(out4), 'the internet works before'):
    lib.done()
check(not any(n == 'knet' for n, _ in before['adapters']), 'no adapter called knet yet')
plain = {'ntp': ntp(), 'stun': bool(stun()), 'http3': http3(), 'browser': browser()}
say('without knet: UDP time server', plain['ntp'], '| STUN', plain['stun'], '| HTTP/3', plain['http3'], '| headless Edge', plain['browser'])
had_part = pathlib.Path(os.environ.get('ProgramFiles', r'C:\Program Files'), 'knet').exists()

env = {}
os.environ.pop('KNET_HELPER', None)
if a.dry:
    bat = lib.BUILD / 'fake_helper.bat'
    bat.write_text(f'@"{sys.executable}" -I "{ROOT / "test" / "app" / "fake_helper.py"}" %*\n')
    env['KNET_HELPER'] = str(bat)
    (lib.BUILD / 'live').mkdir(exist_ok=True)
else:
    env['KNET_LIVE'] = '1'
k = lib.Knet('live', env=env)
if a.dry:
    (k.dir / 'helper.trial').write_text('40')
minute = 40 if a.dry else 60
questions = 0
home_devices = set()


def left():
    return k.state().get('trial')


def connect(**settings):
    """Turns knet on in mode everything. The first time Windows asks."""
    global questions
    k.put('settings', {'kill_switch': False, 'try_first': True, 'block_quic': True, 'choice': 'site', 'laptop_addresses': 0, **settings})
    k.post('connect', {'mode': 'everything', 'server': 'laptop'})
    asked = False
    until = time.time() + 200
    while time.time() < until:
        st = k.state()
        if st['protection']['helper'] == 'asking' and not asked:
            asked = True
            questions += 1
            say('>>> Windows is asking now. The user has to click Yes. (Look at the taskbar if no box is on top.) <<<')
        if st['status'] == 'on' or (st['status'] in ('problem', 'off') and not st.get('retrying')):
            break
        time.sleep(0.1)
    if not check(st['status'] == 'on', 'knet is on', (st['status'], st['why'], st['protection'])):
        for e in k.get('events?after=0')[-12:]:
            say(e)
        raise RuntimeError('knet did not come on; the stage is given up')
    return st


def as_before(what, limit=15):
    def same():
        w = look()
        return all(w[x] == before[x] for x in ('adapters', 'ways', 'hosts', 'names', 'made')) and w
    after = lib.wait(same, limit, 1) or look()
    for x in ('adapters', 'ways', 'hosts', 'names', 'made'):
        check(after[x] == before[x], f'{what}: {x} as before', [r for r in after[x] if r not in before[x]] + [('gone', r) for r in before[x] if r not in after[x]])
    check(bool(lib.wait(lambda: seen(FOUR), 20, 0.5)), what + ': the internet works')


def finish(what):
    """Off, and everything as it was."""
    k.post('disconnect', {})
    ok = lib.wait(lambda: k.state()['status'] == 'off', 25)
    check(bool(ok), what + ': knet is off', k.state()['status'])
    as_before(what)


def in_time(what):
    check(left() is not None, f'{what}: the whole stage fit inside its trial minute (if not, its checks do not count)')


def carried(quic_blocked=True):
    """Programs that know nothing of knet go through it."""
    a4, name = seen(FOUR), seen(NAME)
    check(bool(a4) and same_net(a4, out4), 'IPv4 works for an ordinary program', bool(a4))
    check(bool(name), 'and by name')
    if out6:
        a6 = seen(SIX)
        check(bool(a6) and same_net(a6, out6), 'IPv6 works', bool(a6))
    if plain['ntp']:
        check(ntp(), 'UDP works: a time server answers')
    if plain['stun']:
        s = stun()
        check(s == out4, 'UDP by name works, and STUN sees the address of this way out', bool(s))
    if plain['http3'] and not a.dry:
        h = http3()
        check(h != quic_blocked, 'HTTP/3 is shut off' if quic_blocked else 'HTTP/3 is allowed', h)
    if not str(plain['browser']).startswith('error'):
        b = browser()
        check(bool(b) and not b.startswith('error'), 'a page loads in a headless Edge with its own name lookups', b)
    d = k.get('connections')
    names = {c['program'].lower() for c in d['open'] + d['recent']}
    if not a.dry:
        check(any('curl' in n for n in names), 'the live list shows the program', names)
        check(any('python' in n for n in names), 'and the one that used UDP', names)
        now = look()
        check(any(n == 'knet' for n, _ in now['adapters']), 'the knet adapter is there', now['adapters'])
        check(any(w[0] == 'knet' and w[1] == '0.0.0.0/0' for w in now['ways']) and any(w[0] == 'knet' and w[1] == '::/0' for w in now['ways']), 'and has the way out, both families', now['ways'])
        t = time.time()
        r = ps('(Resolve-DnsName example.com -Type A -DnsOnly -ErrorAction SilentlyContinue | Select -First 1).IPAddress')
        check(bool(r), f'Windows finds names ({time.time() - t:.1f} s)')


def bound_gets_out():
    """A program that insists on the real adapter."""
    return 'ip=' in curl('--interface', home4, FOUR, limit=4)[1]


def transfers():
    big = lib.BUILD / 'big.bin'
    code, _, took = curl('-o', str(big), 'https://h3.speed.cloudflare.com/__down?bytes=25000000', limit=15)
    check(code == 0, f'25 MB down in {took:.1f} s, {25 * 8 / max(took, 0.01):.0f} Mbit/s', code)
    big.write_bytes(bytes(25_000_000))
    code, out, took = curl('-o', 'NUL', '-w', '%{http_code} %{size_upload}', '--data-binary', f'@{big}', '-H', 'Content-Type: application/octet-stream',
                           'https://h3.speed.cloudflare.com/__up', limit=15)
    check(code == 0 and out.startswith('200 25000000'), f'25 MB up in {took:.1f} s, {25 * 8 / max(took, 0.01):.0f} Mbit/s', (code, out))
    big.unlink(missing_ok=True)


def stage_trial():
    global home_devices
    print('== the trial minute, kill switch off', flush=True)
    old = Open()
    check(old.tcp() == 'answered', 'a connection is open before knet')
    connect()
    t0 = time.time()
    check(bool(left()), 'the trial runs', k.state().get('trial'))
    say('a connection from before, kill switch off: TCP', old.tcp(), '| UDP', old.udp())
    old.close()
    carried()
    transfers()
    if not a.dry:
        check(bound_gets_out(), 'with the kill switch off a program bound to the real adapter still gets out')
    r = subprocess.run(['ping', '-n', '2', '-w', '1000', router], capture_output=True, text=True, creationflags=lib.FLAGS)
    check('TTL=' in r.stdout, 'the router answers')
    say('waiting for the minute to end by itself, seconds left:', left())
    lib.wait(lambda: k.state()['status'] == 'off', minute + 15, 0.2)
    took = time.time() - t0
    check(minute - 12 < took < minute + 12, f'it ended by itself after {took:.0f} s', k.state()['status'])
    say('why:', k.state()['why'])
    as_before('after the trial')
    if not a.dry:
        now = devices()
        if had_part:
            say('devices on the Wi-Fi:', len(now), '(the protected part was there before, so there is no count without its rule)')
        else:
            check(look()['firewall'] == 2, 'the two firewall rules are there', look()['firewall'])
            check(not (home_devices - now), f'the same devices with the firewall rule: {len(home_devices)} before, {len(now)} now', f'{len(home_devices - now)} missing')


def stage_kill():
    print('== the kill switch, in a trial', flush=True)
    old = Open()
    check(old.tcp() == 'answered' and old.udp() == 'answered', 'a TCP and a UDP connection are open before knet')
    connect(kill_switch=True)
    check(bool(left()), 'the trial runs')
    t, u = old.tcp(), old.udp()
    old.close()
    if a.dry:
        say('a connection from before: TCP', t, '| UDP', u)
    else:
        check(t in ('silent', 'refused'), 'the TCP connection from before carries nothing any more', t)
        check(u == 'silent', 'nor does the UDP one', u)
    carried()
    if not a.dry:
        check(not bound_gets_out(), 'a program bound to the real adapter gets nothing out')
        r = subprocess.run(['nslookup', '-timeout=2', '-retry=1', 'example.com', router], capture_output=True, text=True, creationflags=lib.FLAGS)
        check('Addresses' not in r.stdout.split('Name:')[-1] and 'Name:' not in r.stdout, "the router's name server is out of reach")
    r = subprocess.run(['ping', '-n', '2', '-w', '1000', router], capture_output=True, text=True, creationflags=lib.FLAGS)
    check('TTL=' in r.stdout, 'the home network is still reachable')
    k.put('settings', {'kill_switch': False, 'block_quic': False})
    time.sleep(3)
    if not a.dry:
        check(bound_gets_out(), 'switched off while connected: it applies at once')
        if plain['http3']:
            check(http3(), 'HTTP/3 allowed while connected: it answers')
    k.put('settings', {'kill_switch': True, 'block_quic': True})
    time.sleep(3)
    if not a.dry:
        check(not bound_gets_out(), 'switched on again: it applies at once')
        if plain['http3']:
            check(not http3(), 'HTTP/3 shut off again: no answer')
    in_time('kill switch')
    finish('kill switch')


def stage_lost():
    print('== the way out stops answering while the kill switch is on', flush=True)
    connect(kill_switch=True)
    server = lib.command_child(k.proc.pid, ' server ')
    if not check(bool(server), 'the practice server runs'):
        return finish('lost')
    gap, down = [], None
    lib.suspend(server)
    try:
        down = lib.wait(lambda: k.state()['status'] != 'on' and k.state(), 20, 0.2)
        check(bool(down), 'the loss is noticed', k.state()['status'])
        if down and not a.dry:
            check(down['status'] == 'blocked', 'and the page says blocked', down['status'])
            for _ in range(2):
                gap.append(bool(seen(FOUR, limit=2)) or bound_gets_out() or bool(seen(NAME, limit=2)) or ntp())
            check(len(gap) > 0 and not any(gap), f'nothing got out while it was down ({len(gap)} rounds)', gap)
    finally:
        lib.suspend(server, False)
    check(bool(k.until('on', 25)), 'it comes back by itself', k.state()['why'])
    check(bool(seen(FOUR)), 'and carries again')
    in_time('lost')
    finish('after the loss')


def stage_addresses():
    if not home6:
        return say('== made-up addresses: skipped, this network has no IPv6')
    print('== made-up addresses for every program', flush=True)
    connect(laptop_addresses=4, choice='connection')
    made = lambda: [x for x in look()['made'] if x not in before['made'] and not x.lower().startswith('fd6b:')]
    if not a.dry:
        m = lib.wait(made, 10, 1)
        check(bool(m) and len(m) == 4 and all(same_net(x, home6) for x in m), 'four new addresses of the home network on the adapter', len(m or []))
    got = [seen(SIX) for _ in range(5)]
    by_name = seen(NAME)          # curl without options: a site with both kinds
    if not a.dry:
        mine = {ipaddress.ip_address(x) for x in made()}
        check(len(set(got)) > 1 and all(g and ipaddress.ip_address(g) in mine for g in got), "sites see made-up ones, not the PC's own", (len(set(got)), sum(1 for g in got if not g)))
        check(':' in by_name and ipaddress.ip_address(by_name) in mine, 'a program that asks by name and prefers IPv4 is seen from a made-up address', by_name or 'nothing')
    in_time('addresses')
    finish('addresses')
    k.put('settings', {'laptop_addresses': 0, 'choice': 'site'})


def stage_wifi():
    if a.dry:
        return say('== Wi-Fi off and on: skipped in a dry run')
    profile = wifi_profile()
    if not profile:
        return check(False, 'Wi-Fi off and on: netsh names no Wi-Fi profile (is Location allowed in Windows?), not tried')
    print('== Wi-Fi off and on, kill switch on', flush=True)
    connect(kill_switch=True)
    safety = wifi_safety(profile)
    try:
        check(wifi(profile, False), 'Wi-Fi off')
        st = lib.wait(lambda: (s := k.state())['status'] != 'on' and s, 20, 0.2)
        check(bool(st) and st['status'] == 'blocked', 'the page says blocked', st and (st['status'], st['why']))
        time.sleep(5)
    finally:
        check(wifi(profile, True), 'Wi-Fi asked to connect again')
    check(bool(k.until('on', 30)), 'on again by itself', k.state()['why'])
    if wifi_profile():
        safety.kill()             # connected: it must not interrupt later stages
    check(bool(lib.wait(lambda: seen(FOUR), 10, 0.5)), 'and carries again')
    four = lib.wait(lambda: real_adapter()[1], 10, 1)
    check('ip=' not in curl('--interface', four, FOUR, limit=4)[1], 'the block is still there')
    in_time('Wi-Fi')
    finish('Wi-Fi')


def stage_keep():
    print('== kept', flush=True)
    connect()
    k.post('keep', {})
    check(left() is None and k.get('settings')['try_first'] is False, 'Keep ends the trial', (left(), k.get('settings')['try_first']))
    time.sleep(minute + 5)
    check(k.state()['status'] == 'on', 'still on after more than a minute', k.state()['why'])
    carried()
    finish('kept, then off')


def stage_killed():
    print('== knet itself is killed during a trial, kill switch on: everything undone without a click', flush=True)
    others = knet_processes()
    connect(kill_switch=True)
    check(bool(left()), 'the trial runs')
    ours = knet_processes() - others
    k.proc.kill()                   # the program this script started, nothing else
    k.proc.wait(10)
    t = time.time()
    if not a.dry:
        gone = lib.wait(lambda: not (knet_processes() & ours) and not knet_processes() - others, 15, 0.5)
        check(bool(gone), 'no knet process is left, the elevated ones too', len(knet_processes() - others))
    check(bool(lib.wait(lambda: seen(FOUR), 15, 0.5)), f'the internet works again ({time.time() - t:.0f} s)')
    as_before('after the kill')
    say('A box "knet stopped" must NOT have appeared. Did you see one?')


try:
    if not a.dry and not had_part and 'trial' in stages:
        home_devices = devices()
        say('devices on the Wi-Fi before the protected part exists:', len(home_devices))
    for name in stages:
        try:
            globals()['stage_' + name]()
        except Exception:
            check(False, f'stage {name} broke off', traceback.format_exc())
        if name != 'killed' and k.proc.poll() is None and k.state()['status'] != 'off':
            k.post('disconnect', {})
            lib.wait(lambda: k.state()['status'] == 'off', 25)
        if not lib.wait(lambda: seen(FOUR), 25, 1):
            check(False, 'the internet does not work after stage ' + name + ': no further stage. Restart Windows: knet\'s filters end with it')
            break
    check(questions <= 1, f'Windows asked at most once ({questions} times)')
finally:
    k.stop()
    print('== at the very end', flush=True)
    as_before('at the end')
lib.done()
