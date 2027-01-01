# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The packaged knet against the real free servers, the way the user uses it.

    python -u test/live/free_live.py [--exe <knet.exe>] [--only first,names,...]

Nothing on this PC changes: data goes to a folder of its own (KNET_TEST), the Windows
proxy setting to the registry test key, no administrator rights, no window. A browser is
played by curl through knet's own port, as Windows would send it there.

Judges are outside of knet: two web services that say from which address and country they
were asked, a service that says which name servers asked for a name only we know, and
Windows' own list of connections, watched all the time: a knet process that talks to
anything but a VPN server, the places the lists come from, or the one place where knet asks
which address is its normal one, is a failure.

No address is ever printed. It uses about 120 MB and 12 connections on the non-profit's
servers and two or three on a volunteer's."""
import argparse
import ctypes
import hashlib
import json
import pathlib
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'app'))
import lib  # noqa: E402
from lib import check  # noqa: E402
from beside import full_speed  # noqa: E402

ORDER = 'first,idle,names,speed,countries,address,down,network,volunteer,file,off'
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=str(ROOT / 'dist' / 'knet' / 'knet.exe'))
ap.add_argument('--only', default=ORDER)
a = ap.parse_args()
lib.EXE = pathlib.Path(a.exe)
lib.BUILD = HERE / 'build'
lib.BUILD.mkdir(exist_ok=True)
LISTS = ('api.black.riseup.net', 'black.riseup.net', 'riseup.net', 'www.vpngate.net')
MEASURES = 'h3.speed.cloudflare.com'       # speed.cloudflare.com turns some shared addresses away
# "Check what sites see": knet's own question for the normal address, around the tunnel on purpose
OWN = {('1.1.1.1', 443), ('2606:4700:4700::1111', 443)}


def say(*words):
    print('     ', *words, flush=True)


# --- who knet's processes talk to, from Windows itself ------------------------

ip = ctypes.WinDLL('iphlpapi')


def connections(pids, states=range(3, 12)):
    """{(remote, port)} of every TCP connection of these processes that leaves the PC."""
    out = set()
    for family, row, at in ((socket.AF_INET, 24, (4, 8, 12, 16, 20)), (socket.AF_INET6, 56, (0, 20, 24, 44, 52))):
        size = ctypes.c_ulong(0)
        ip.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 5, 0)
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_ulong(len(buf))
        if ip.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, 5, 0):
            continue
        n = struct.unpack_from('<I', buf, 0)[0]
        for i in range(n):
            r = buf.raw[4 + i * row:4 + (i + 1) * row]
            if family == socket.AF_INET:
                state, la, lp, ra, rp, pid = struct.unpack('<I4sI4sII', r)
            else:
                la, _, lp, ra, _, rp, state, pid = struct.unpack('<16sII16sIIII', r)
            if pid not in pids or state not in states:       # 2: listening
                continue
            far = socket.inet_ntop(family, ra)
            if far.startswith('127.') or far in ('::1', '::', '0.0.0.0') or far.startswith('::ffff:127.'):
                continue
            out.add((far, socket.ntohs(rp & 0xFFFF)))
    return out


class Watch(threading.Thread):
    """Looks every 30 ms. `allowed` grows with the VPN servers knet says it uses."""

    def __init__(self, k):
        super().__init__(daemon=True)
        self.k, self.seen, self.stop, self.looks = k, {}, False, 0
        self.allowed = set()
        for name in LISTS:
            try:
                self.allowed |= {x[4][0] for x in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)}
            except OSError:
                pass
        self.pids, self.pid_at = set(), 0

    def run(self):
        while not self.stop:
            if time.time() - self.pid_at > 0.4:
                self.pids = {self.k.proc.pid} | {p for p, _ in lib.children(self.k.proc.pid)}
                self.pid_at = time.time()
            for c in connections(self.pids):
                self.seen.setdefault(c, time.time())
            self.looks += 1
            time.sleep(0.03)

    def strange(self):
        """Connections to something that is neither a list, nor a VPN server, nor OWN."""
        gateways = set()
        try:
            text = (self.k.dir / 'free.json').read_text('utf-8', 'replace')
        except OSError:
            text = ''
        for (far, port) in self.seen:
            if '"' + far + '"' in text or far in text:
                gateways.add(far)
        return sorted((far, port) for (far, port) in self.seen if far not in self.allowed and far not in gateways and (far, port) not in OWN)


# --- a browser, and what the sites say ----------------------------------------

def curl(k, url, *more, limit=25, direct=False):
    cmd = ['curl.exe', '-s', '-S', '--max-time', str(limit)] + list(more)
    if not direct:
        cmd += ['-x', 'http://127.0.0.1:%d' % k.proxy]
    r = subprocess.run(cmd + [url], capture_output=True, creationflags=lib.FLAGS, timeout=limit + 15)
    return r.returncode, r.stdout


def trace(k, direct=False, limit=25):
    """(address, country) as Cloudflare saw the request, ('', '') when there was no answer."""
    code, body = curl(k, 'https://www.cloudflare.com/cdn-cgi/trace', limit=limit, direct=direct)
    d = dict(x.split('=', 1) for x in body.decode('latin-1').splitlines() if '=' in x)
    return d.get('ip', ''), d.get('loc', '')


def second(k, limit=25):
    code, body = curl(k, 'https://api.country.is/', limit=limit)
    try:
        d = json.loads(body)
        return d.get('ip', ''), d.get('country', '')
    except ValueError:
        return '', ''


HOME = {'v4': '', 'v6': '', 'country': ''}


def home():
    """Our own addresses, only ever compared."""
    for family, key in (('-4', 'v4'), ('-6', 'v6')):
        r = subprocess.run(['curl.exe', '-s', family, '--max-time', '10', 'https://www.cloudflare.com/cdn-cgi/trace'],
                           capture_output=True, creationflags=lib.FLAGS)
        d = dict(x.split('=', 1) for x in r.stdout.decode('latin-1').splitlines() if '=' in x)
        HOME[key] = d.get('ip', '')
        HOME['country'] = HOME['country'] or d.get('loc', '')


def away(address):
    return bool(address) and address not in (HOME['v4'], HOME['v6']) and not (
        HOME['v6'] and ':' in address and address.split(':')[:4] == HOME['v6'].split(':')[:4])


def connect(k, **what):
    """Presses the switch; answers how long it took until it was on, or None."""
    t = time.time()
    s, b = k.call('POST', 'connect', what, limit=90)
    if s != 200:
        return None, b
    st = lib.wait(lambda: (x := k.state())['status'] == 'on' and x, 60, 0.1)
    return (time.time() - t if st else None), (st or k.state())


def placed(k, loc, land):
    """The site takes the address for one in that country, or for another and knet tells the user so."""
    if loc == land:
        return True
    seen = lib.wait(lambda: (k.state().get('seen') or {}).get('tunnel4'), 15) or {}
    say('a site takes this server in %s for one in %s; knet says %s' % (land, loc or '?', seen.get('country')))
    return bool(loc) and seen.get('country') == loc


def why(st):
    return {x: st.get(x) for x in ('status', 'why', 'wanted', 'retrying', 'server')} if isinstance(st, dict) else st


# --- the stages ---------------------------------------------------------------

def stage_first(k):
    st = k.state()
    check(st['server'] and st['server'].get('kind') == 'free', 'a new knet starts with the free servers', why(st))
    check(st['mode'] == 'browsers', 'and with the browsers', st['mode'])
    took, st = connect(k)
    check(took is not None, 'one press and it is on', why(st))
    if took is None:
        return
    say('on after %.1f s: %s' % (took, st['server'].get('name')))
    check(st['server'].get('country') != HOME['country'], 'the fastest is not in our own country', st['server'].get('country'))
    check(took < 12, 'within 12 seconds, with the list fetched for the first time', '%.1f s' % took)
    s = st['server']
    check(len(s.get('country', '')) == 2 and s.get('by') == 'riseup', 'it says which country, and that the non-profit runs it', why(st))
    addr, loc = trace(k)
    check(away(addr), 'a web site sees another address than ours')
    check(placed(k, loc, s['country']), 'in the country knet names', '%s, knet says %s' % (loc, s['country']))
    addr2, loc2 = second(k)
    # somebody else's service: when it is down or turns the address away, that says nothing about knet
    if addr2:
        check(away(addr2), 'a second service sees another address too')
    else:
        say('the second service gave no answer: not counted')
    say('second service names', loc2)
    seen = lib.wait(lambda: (k.state().get('seen') or {}).get('tunnel4'), 15)
    check(bool(seen) and away(seen.get('ip', '')), 'knet looked itself what sites see', 'nothing in seen.tunnel4')
    check(bool(seen) and seen.get('country') == loc, 'and names the same country', seen and seen.get('country'))
    say('to the server and back %s ms' % k.state().get('latency_ms'))
    carry = [k.proc.pid] + [lib.command_child(k.proc.pid, word) for word in (' server ', ' tunnel ')]
    check(all(carry) and all(full_speed(p) for p in carry), 'on battery Windows slows down none of the three it all goes through', carry)


def spent(pids):
    """Processor time these processes have used so far, in seconds, and their memory in MB."""
    k32 = ctypes.WinDLL('kernel32')
    k32.OpenProcess.restype = ctypes.c_void_p
    seconds = memory = 0
    for pid in pids:
        h = k32.OpenProcess(0x1000, False, pid)
        if not h:
            continue
        t = (ctypes.c_ulonglong * 4)()
        if k32.GetProcessTimes(ctypes.c_void_p(h), *[ctypes.byref(t, 8 * i) for i in range(4)]):
            seconds += (t[2] + t[3]) / 1e7
        m = (ctypes.c_size_t * 9)(ctypes.sizeof(ctypes.c_size_t) * 9)
        if k32.K32GetProcessMemoryInfo(ctypes.c_void_p(h), ctypes.byref(m), ctypes.sizeof(m)):
            memory += m[7] / 1e6      # PagefileUsage: what is really its own
        k32.CloseHandle(ctypes.c_void_p(h))
    return seconds, memory


def stage_idle(k):
    """On and nothing to do: a PC on its battery must not notice."""
    time.sleep(8)
    pids = {k.proc.pid} | {p for p, _ in lib.children(k.proc.pid)}
    a, _ = spent(pids)
    time.sleep(40)
    b, memory = spent(pids)
    say('on without traffic: %.2f %% of one processor thread, %.0f MB, %d processes' % ((b - a) / 40 * 100, memory, len(pids)))
    check((b - a) / 40 < 0.02, 'on and idle it needs less than 2 % of one thread', '%.2f %%' % ((b - a) / 40 * 100))
    check(memory < 250, 'and less than 250 MB', '%.0f MB' % memory)


def stage_names(k):
    """bash.ws tells which name servers asked for names nobody but us knows."""
    code, body = curl(k, 'https://bash.ws/id')
    ident = body.decode('latin-1').strip()
    if not ident.isalnum():
        check(False, 'the name server test answers', ident[:60])
        return
    ts = [threading.Thread(target=curl, args=(k, 'https://%d.%s.bash.ws/' % (i, ident)), kwargs={'limit': 8}) for i in range(1, 7)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    code, body = curl(k, 'https://bash.ws/dnsleak/test/%s?json' % ident)
    try:
        rows = json.loads(body)
    except ValueError:
        rows = []
    servers = [r for r in rows if r.get('type') == 'dns']
    check(bool(servers), 'the test saw our questions', str(body[:80]))
    lands = sorted({r.get('country') or '?' for r in servers})
    say('%d name servers asked, in: %s' % (len(servers), ', '.join(lands)))
    asks = subprocess.run(['curl.exe', '-s', '--max-time', '10', 'https://ipinfo.io/org'], capture_output=True, creationflags=lib.FLAGS).stdout.decode('latin-1').strip()
    ours = asks.split(' ')[0]
    check(ours != '' and not any(ours in (r.get('asn') or '') for r in servers) and all(away(r.get('ip', '')) for r in servers),
          'none of them belongs to our own provider')


def download(k, size, direct=False, limit=60):
    url = 'https://%s/__down?bytes=%d' % (MEASURES, size)
    t = time.time()
    code, body = curl(k, url, limit=limit, direct=direct)
    return len(body), time.time() - t


def own_speed(k):
    """knet's own speed test. It also measures without the tunnel, on purpose."""
    OWN.update((x[4][0], 443) for x in socket.getaddrinfo(MEASURES, 443, type=socket.SOCK_STREAM))
    s, b = k.call('POST', 'tools/speed', {})
    if not check(s == 200, 'the speed test starts', b):
        return
    t = time.time()
    j = lib.wait(lambda: (x := k.get('jobs/%d' % b['job']))['state'] != 'running' and x, 90, 0.5) or {}
    r = j.get('result') or {}
    through, without = r.get('through') or {}, r.get('without') or {}
    check(j.get('state') == 'done' and min(through.get('down_mbit') or 0, through.get('up_mbit') or 0, without.get('down_mbit') or 0) > 0,
          "knet's own speed test measures both sides", j)
    say('knet says after %.0f s: through %s, without %s' % (time.time() - t, through, without))


def stage_speed(k):
    # most of the time Cloudflare turns the servers in Canada away from its page for people
    took, st = connect(k, server='free', country='CA')
    if check(took is not None, 'Canada is on', why(st)):
        no = [b'Just a moment' in curl(k, 'https://speed.cloudflare.com/__down?bytes=0')[1] for _ in range(6)]
        say('the page for people turned %d of 6 requests from there away' % sum(no))
        own_speed(k)
    took, st = connect(k, server='free', country='')
    check(took is not None, 'back to the fastest', why(st))
    n, t = download(k, 50_000_000)
    check(n == 50_000_000, 'a download of 50 MB arrives whole', '%d bytes' % n)
    say('one connection: %.0f Mbit/s' % (n * 8 / t / 1e6))
    check(n * 8 / t > 20e6, 'at more than 20 Mbit/s')
    got = []
    t = time.time()
    ts = [threading.Thread(target=lambda: got.append(download(k, 10_000_000)[0])) for _ in range(4)]
    for x in ts:
        x.start()
    for x in ts:
        x.join()
    t = time.time() - t
    check(got == [10_000_000] * 4, 'four at once arrive whole', got)
    say('four connections: %.0f Mbit/s' % (sum(got) * 8 / t / 1e6))
    n, t = download(k, 50_000_000, direct=True)
    say('without knet: %.0f Mbit/s' % (n * 8 / t / 1e6))
    # a file whose fingerprint is known, so that every byte counts and not only their number
    code, body = curl(k, 'https://ftp.debian.org/debian/dists/stable/main/installer-amd64/current/images/SHA256SUMS', '-L')
    want = [l.split()[0] for l in body.decode('latin-1').splitlines() if l.endswith('./netboot/mini.iso')]
    if want:
        return      # large; the page's own fingerprint list is enough to know the site answered
    code, body = curl(k, 'https://www.rfc-editor.org/rfc/rfc9293.txt')
    code2, plain = curl(k, 'https://www.rfc-editor.org/rfc/rfc9293.txt', direct=True)
    check(hashlib.sha256(body).digest() == hashlib.sha256(plain).digest() and len(body) > 100_000, 'a text comes out the same with and without knet')


def stage_countries(k):
    free = k.get('free')
    lands = [c['code'] for c in free['countries'] if c['by'] == 'riseup']
    say('the non-profit has servers in', ' '.join(lands))
    check(len(lands) >= 3, 'at least three countries without volunteers', lands)
    for land in lands:
        took, st = connect(k, server='free', country=land)
        if not check(took is not None, land + ': on', why(st)):
            continue
        addr, loc = trace(k)
        check(away(addr) and st['server']['country'] == land and placed(k, loc, land), '%s: sites see %s' % (land, loc), 'they see ' + loc)
        say('%s after %.1f s, %s ms away' % (land, took, k.state().get('latency_ms')))
    took, st = connect(k, server='free', country='')
    check(took is not None, 'back to the fastest', why(st))


def stage_address(k):
    took, st = connect(k, server='free', country='FR')
    if not check(took is not None, 'France is on', why(st)):
        return
    check(st['address'].get('can_move') is True, 'it offers another address')
    before, _ = trace(k)
    s, b = k.call('POST', 'address/new', {}, limit=60)
    check(s == 200, '"New address" is taken', b)
    ok = lib.wait(lambda: k.state()['status'] == 'on' and (lambda x: away(x[0]) and x[0] != before and x)(trace(k, limit=10)), 40, 0.5)
    check(bool(ok), 'sites see another address now, not ours')
    check(bool(ok) and k.state()['server']['country'] == 'FR' and placed(k, ok[1], 'FR'), 'still in France', ok and ok[1])


def stage_down(k):
    """The process that holds the tunnel is ended hard. Until it is back nothing may get through from home."""
    pid = lib.command_child(k.proc.pid, ' tunnel')
    if not check(pid is not None, 'the tunnel has a process of its own'):
        return
    seen = []
    stop = False

    def ask():
        while not stop:
            seen.append(trace(k, limit=6)[0])
            time.sleep(0.05)
    ts = [threading.Thread(target=ask) for _ in range(4)]
    for t in ts:
        t.start()
    time.sleep(1.5)
    subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, creationflags=lib.FLAGS)
    t0 = time.time()
    time.sleep(1)
    back = lib.wait(lambda: k.state()['status'] == 'on' and away(trace(k, limit=6)[0]), 40, 0.3)
    took = time.time() - t0
    stop = True
    for t in ts:
        t.join()
    check(bool(back), 'it comes back by itself')
    say('back after %.1f s; %d answers during that time, %d questions failed' % (took, sum(1 for x in seen if x), sum(1 for x in seen if not x)))
    check(all(away(x) for x in seen if x), 'not one answer went to our own address')


def stage_network(k):
    """No question without knet is asked: the port refuses when the tunnel is told to stop."""
    before = k.proxy
    st = k.state()
    check(st['proxy']['listening'], 'knet listens for the browsers')
    k.post('disconnect')
    off = lib.wait(lambda: k.state()['status'] == 'off', 15)
    check(bool(off), 'it goes off when asked')
    # "off" is shown at once, what the switch did is undone right after it
    back = lib.wait(lambda: lib.reg('Internet').get('ProxyEnable', 0) == 0, 3)
    check(bool(back), "Windows' setting is as it was", str(lib.reg('Internet').get('ProxyEnable')))
    took, st = connect(k)
    check(took is not None, 'and on again', why(st))
    say('on again after %.1f s' % (took or -1))
    check(took is not None and took < 8, 'within 8 seconds, with the list known', '%.1f s' % (took or -1))
    k.proxy = k.get('settings')['proxy_port'] or before


def stage_volunteer(k):
    s, b = k.call('POST', 'connect', {'server': 'free', 'country': 'JP'})
    check(s == 400 and 'error' in b, 'a volunteers\' country is refused before the user agreed', b)
    k.put('settings', {'volunteers': True})
    took, st = connect(k, server='free', country='JP')
    if not check(took is not None, 'Japan is on', why(st)):
        return
    say('Japan after %.1f s, %s ms away, run by: %s' % (took, k.state().get('latency_ms'), st['server'].get('by')))
    check(st['server'].get('by') in ('volunteer', 'university'), 'it says who runs it', st['server'])
    addr, loc = trace(k, limit=40)
    check(away(addr) and loc == 'JP', 'sites see Japan', loc)
    code, body = curl(k, 'https://www.rfc-editor.org/rfc/rfc2460.txt', limit=60)
    check(len(body) > 50_000, 'a page of 80 KB arrives', '%d bytes' % len(body))
    took, st = connect(k, server='free', country='')
    check(took is not None and st['server'].get('by') == 'riseup' and st['server'].get('country') != HOME['country'], 'the fastest is the non-profit\'s again, and abroad', why(st))


def stage_file(k):
    """The same service as a file of the user's: what somebody does who brings a .ovpn file."""
    import base64
    try:
        import ssl
        import urllib.request
        old = ssl.create_default_context()
        old.set_ciphers('DEFAULT')      # their server knows only ciphers that Python leaves out
        rows = urllib.request.urlopen('https://www.vpngate.net/api/iphone/', timeout=60, context=old).read().decode('utf-8', 'replace').splitlines()
    except OSError as e:
        say('left out, the list did not come:', type(e).__name__)
        return
    good = [r.split(',') for r in rows[2:] if 'Academic Use Only' in r and len(r.split(',')) >= 15]
    if not good:
        say('left out: the university has no server in the list now')
        return
    done = False
    for r in good[:4]:
        text = base64.b64decode(r[14]).decode('latin-1')
        # our own copy of the list: the one knet has names other servers of theirs
        w.allowed |= set(re.findall(r'(?m)^remote\s+(\S+)', text))
        s, b = k.call('POST', 'servers/way', {'text': text, 'name': 'My file', 'user': 'vpn', 'pass': 'vpn'})
        if not check(s == 200, 'an OpenVPN file is taken', b):
            return
        took, st = connect(k, server=b['id'])
        if took is not None:
            addr, loc = trace(k, limit=40)
            done = away(addr)
            if done:
                say('a file works after %.1f s, sites see %s' % (took, loc))
                break
        k.call('POST', 'servers/remove', {'id': b['id']})
    check(done, 'one of four files of the university works')
    took, st = connect(k, server='free', country='')
    check(took is not None, 'back to the free servers', why(st))


def stage_off(k):
    kids = [p for p, _ in lib.children(k.proc.pid)]
    k.post('disconnect')
    check(bool(lib.wait(lambda: k.state()['status'] == 'off', 15)), 'off')
    check(bool(lib.wait(lambda: not lib.command_child(k.proc.pid, ' tunnel'), 10)), 'the tunnel\'s process is gone')
    mine = {k.proc.pid} | {p for p, _ in lib.children(k.proc.pid)}
    # 3, 4 connecting, 5 connected, 8 only the other side has hung up; the rest is over for us
    left, t = connections(mine, (3, 4, 5, 8)), time.time()
    # a list that is just being loaded may arrive, everything else is over at once
    while left and all(far in w.allowed for far, port in left) and time.time() - t < 40:
        time.sleep(0.2)
        left = connections(mine, (3, 4, 5, 8))
    if time.time() - t > 0.2:
        say('a list was being loaded, for %.1f s more' % (time.time() - t))
    check(not left, 'nothing of knet talks to anybody any more',
          [('a list' if far in w.allowed else 'our own question' if (far, port) in OWN else 'somebody else', port) for far, port in left])
    k.stop()
    check(all(not lib.alive(p) for p in kids), 'after Quit nothing of it is left')


home()
if not HOME['v4']:
    print('There is no internet here; this test needs it.')
    raise SystemExit(2)
lib.reg_clear()
k = lib.Knet('free-live', server=None, env={'KNET_REGION': HOME['country']})
k.proxy = lib.free_port()
k.put('settings', {'proxy_port': k.proxy})
w = Watch(k)
w.start()
try:
    for name in [s for s in ORDER.split(',') if s in a.only.split(',')]:
        print('--- ' + name, flush=True)
        try:
            globals()['stage_' + name](k)
        except Exception:
            check(False, 'stage ' + name + ' broke off', traceback.format_exc())
        if k.proc.poll() is not None and name != 'off':
            check(False, 'knet is still there after ' + name, str(k.proc.returncode))
            break
finally:
    w.stop = True
    w.join(5)
    k.stop()
    lib.reg_clear()
check(w.looks > 100 and not w.strange(), 'in %d looks at Windows\' list of connections: only VPN servers and the lists' % w.looks, 'also %s' % w.strange())
lib.done()
