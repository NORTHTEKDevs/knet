# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Tests of free.kry through build/free.exe (main.kry here).

    python -u free_test.py [--exe F] [--offline F] [--real <folder with the real samples>] [section ...]

The servers are played here on 127.71.x.x, the lists come from files (KNET_TEST), so
nothing leaves the PC. No key is ever printed, not even one of ours."""
import argparse
import base64
import ctypes
import json
import os
import pathlib
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

import made
from made import DAY, NOW, conf, csv, eip, gateway, near, row

HERE = pathlib.Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=str(HERE / 'build' / 'free.exe'))
ap.add_argument('--offline', default=str(HERE / 'build' / 'offline.exe'))
ap.add_argument('--real')
ap.add_argument('sections', nargs='*')
a = ap.parse_args()
a.exe, a.offline = os.path.abspath(a.exe), os.path.abspath(a.offline)
WORK = HERE / 'work' / str(os.getpid())
FAILED = []
GOOD = 0
LAPTOP = '127.71.'
# what a PC with little time for us may add to a time (ms)
LATE = 700


def check(ok, what, more=''):
    global GOOD
    if ok:
        GOOD += 1
    else:
        FAILED.append(what)
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok or more == '' else f'  [{hide(str(more))[:300]}]'), flush=True)
    return ok


def hide(t):
    return re.sub(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END|$)', r'\1 ... \2', t, flags=re.S)


class Talk:
    """The driver: words in, a dict out."""

    def __init__(self, folder=None, exe=None):
        env = os.environ.copy()
        env.pop('KNET_TEST', None)
        if folder:
            env['KNET_TEST'] = str(folder)
        self.p = subprocess.Popen([exe or a.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        self.last = ''

    def __call__(self, *words):
        self.last = '\t'.join(str(w) for w in words)
        try:
            self.p.stdin.write(self.last.encode() + b'\n')
            self.p.stdin.flush()
        except OSError:
            pass
        line = self.p.stdout.readline()
        if not line:
            raise AssertionError(f'the program ended with {self.p.wait()} at: {self.last[:200]}')
        return json.loads(line)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            self.p.stdin.write(b'quit\n')
            self.p.stdin.flush()
            self.p.wait(10)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()
        self.p.stdin.close()
        self.p.stdout.close()


class Place:
    """A test folder: free/ with the answers, data/ for free.json."""

    def __init__(self, name):
        self.dir = WORK / name
        shutil.rmtree(self.dir, ignore_errors=True)
        (self.dir / 'free').mkdir(parents=True)
        self.data = self.dir / 'data'
        self.data.mkdir()
        self.saved = self.data / 'free.json'

    def put(self, **answers):
        """gateways, cert, ca, relays: text or bytes, None takes it away; <name>_ms: how long it takes."""
        for name, value in answers.items():
            ms = name.endswith('_ms')
            file = self.dir / 'free' / ({'gateways': 'eip-service.json', 'cert': 'cert', 'ca': 'ca.crt', 'relays': 'vpngate.csv'}[name.removesuffix('_ms')] + ('.ms' if ms else ''))
            if value is None:
                file.unlink(missing_ok=True)
            else:
                file.write_bytes(value if isinstance(value, bytes) else str(value).encode())
        return self

    def all(self, gateways=None, relays=None):
        return self.put(gateways=eip(gateways or [gateway('51.159.197.108')]), cert=made.cert_answer(), ca=made.CA_FILE, relays=csv(relays if relays is not None else [row('24.1.1.1')]))

    def talk(self, **more):
        k = Talk(self.dir, **more)
        k('open', self.data)
        return k

    def file(self, name, content):
        f = self.dir / name
        f.write_bytes(content if isinstance(content, bytes) else content.encode('utf-8', 'surrogateescape'))
        return f


def settle(k, seconds=10):
    end = time.monotonic() + seconds
    while k('loading')['loading'] and time.monotonic() < end:
        time.sleep(0.01)


def loaded(k):
    says = k('load', 5000)['says']
    settle(k)
    return says


def servers(k, kind=None, state=1):
    return [r for r in k('rows')['rows'] if r['state'] == state and (kind is None or r['kind'] in kind)]


# --- pretend servers ---------------------------------------------------------

def hello_answer(p):
    return bytes([8 << 3]) + os.urandom(8) + b'\x01' + p[10:14] + p[1:9] + struct.pack('>I', 0)


ODD = {
    'good': hello_answer,
    'second': hello_answer,
    'session': lambda p: hello_answer(p[:1] + os.urandom(8) + p[9:]),
    'opcode': lambda p: bytes([4 << 3]) + hello_answer(p)[1:],
    'short': lambda p: hello_answer(p)[:25],
    'no acks': lambda p: hello_answer(p)[:9] + b'\0' + hello_answer(p)[10:],
    'many acks': lambda p: hello_answer(p)[:9] + b'\xff' + hello_answer(p)[10:],
    'echo': lambda p: p,
    'rubbish': lambda p: os.urandom(1200),
    'empty': lambda p: b'',
}


class Udp(threading.Thread):
    """Answers the first packet of OpenVPN: after `delay` seconds, and `how`."""

    def __init__(self, address, how='good', delay=0.0, port=27194):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((address, port))
        self.how, self.delay, self.got, self.wrong = how, delay, 0, 0
        self.start()

    def run(self):
        while True:
            try:
                p, who = self.s.recvfrom(4096)
            except ConnectionResetError:
                continue
            except OSError:
                return
            self.got += 1
            if len(p) != 14 or p[0] != 0x38 or p[9:] != bytes(5):
                self.wrong += 1
            if self.how == 'silent' or (self.how == 'second' and self.got % 2 == 1):
                continue
            r = ODD[self.how](p)
            if self.delay:
                threading.Timer(self.delay, self.send, (r, who)).start()
            else:
                self.send(r, who)

    def send(self, r, who):
        try:
            self.s.sendto(r, who)
        except OSError:
            pass

    def end(self):
        self.s.close()


class Tcp:
    """Takes a connection and says nothing."""

    def __init__(self, address, port=27443):
        self.s = socket.socket()
        self.s.bind((address, port))
        self.s.listen(100)
        self.got = 0
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.got += 1
            threading.Thread(target=self.hold, args=(c,), daemon=True).start()

    @staticmethod
    def hold(c):
        with c:
            try:
                c.recv(1)
            except OSError:
                pass

    def end(self):
        self.s.close()


# --- the sections ------------------------------------------------------------

def read_ovpn(text):
    """An .ovpn text read again by somebody else: (lines, blocks)."""
    blocks = {n: b for n, b in re.findall(r'<(\w+)>\n(.*?)</\1>\n', text, re.S)}
    return re.sub(r'<(\w+)>\n.*?</\1>\n', '', text, flags=re.S).splitlines(), blocks


def flat(pem):
    return re.sub(r'\s', '', pem)


def real_shape(where, answers, name):
    """Lists of the real shape, checked against what Python reads out of the same files."""
    p = Place(name)
    p.put(**answers)
    want = json.loads(answers['gateways'])
    lines = [x.split(b',') for x in answers['relays'].split(b'\r\n')[2:] if x.count(b',') == 14]
    with p.talk() as k:
        check(k('at')['at'] == 0 and k('says')['says'] == '' and k('countries')['countries'] == [], f'{where}: nothing is known before the first load')
        r = k('load', 5000)
        check(r['says'] == '' and r['took'] < 1000 + LATE, f'{where}: loaded in {r["took"]} ms', r)
        settle(k)
        check(k('says')['says'] == '' and abs(k('at')['at'] - time.time()) < 5, f'{where}: nothing is missing, and the list is from now')
        rows = k('rows')
        own = [x for x in rows['rows'] if x['kind'] == 1]
        others = [x for x in rows['rows'] if x['kind'] != 1]
        places = want['locations']
        got = sorted((x['address'], x['country'], x['city']) for x in own)
        check(got == sorted((g['ip_address'], places[g['location']]['country_code'], places[g['location']]['name']) for g in want['gateways']) and len(own) > 0, f'{where}: all {len(own)} gateways with country and city')
        got = sorted((x['address'], x['country'], x['speed'], x['sessions'], x['ways'][0] // 2, x['ways'][0] % 2) for x in others)
        from_file = []
        for c in lines:
            t = base64.b64decode(c[14]).decode('utf-8', 'replace')
            from_file.append((c[1].decode(), c[6].decode(), int(c[4]) // 1000000, int(c[7]), int(re.search(r'^remote \S+ (\d+)', t, re.M).group(1)), int('\nproto tcp' in t)))
        left_out = [x for x in from_file if x[1] in 'CN RU IR BY KP TM CU SY MM'.split()]
        check(got == sorted(x for x in from_file if x not in left_out) and len(got) > 50, f'{where}: all {len(got)} relays with country, speed, sessions and port')
        check(sum(1 for x in others if x['kind'] == 3) == sum(1 for c in lines if b'Academic Use Only' in c[12]) > 0, f'{where}: the university\'s own are known')
        check(rows['texts'] <= 10, f'{where}: what the servers share is kept once ({rows["texts"]} texts)')

        c = k('countries')['countries']
        by = [x for x in c if x['by'] == 'riseup']
        rest = [x for x in c if x['by'] == 'volunteer']
        ours = {places[g['location']]['country_code'] for g in want['gateways']}
        check(c == by + rest and by == sorted(by, key=lambda x: x['name']) and rest == sorted(rest, key=lambda x: x['name']), f'{where}: Riseup\'s countries come first, then by name')
        check({x['code'] for x in by} == ours and {x['code'] for x in rest} == {x[1] for x in from_file if x not in left_out} - ours, f'{where}: each country once, and Riseup\'s where both have servers')
        check(all(x['servers'] == sum(1 for g in want['gateways'] if places[g['location']]['country_code'] == x['code']) for x in by) and all(x['servers'] == sum(1 for f in from_file if f[1] == x['code']) for x in rest), f'{where}: the counts are right')
        check(all(x['ms'] is None for x in c) and all(set(x) == {'code', 'name', 'by', 'servers', 'ms'} for x in c), f'{where}: nothing is measured yet')
        check(k('known', 'jp')['known'] and k('known', 'NL')['known'] and not any(k('known', x)['known'] for x in ('XX', 'AQ', '', 'JPN', 'J', '日')), f'{where}: known and unknown countries')

        text, blocks = read_ovpn(k('text', own[0]['ticket'])['text'])
        host = own[0]['address']
        check([x for x in text if x.startswith('remote ')] == [f'remote {host} {n} {t}' for n, t in ((1194, 'udp'), (53, 'udp'), (80, 'udp'), (1194, 'tcp'), (80, 'tcp'), (53, 'tcp'))], f'{where}: Riseup\'s ways in, UDP first', text)
        check(sorted(x for x in text if not x.startswith('remote ')) == sorted(['client', 'dev tun', 'nobind', 'cipher AES-256-GCM', 'data-ciphers AES-256-GCM', 'auth SHA512', 'remote-cert-tls server', 'pull-filter ignore "ifconfig-ipv6"']), f'{where}: and the lines around them', text)
        cert = answers['cert'] if isinstance(answers['cert'], str) else answers['cert'].decode()
        check(flat(blocks['key'] + blocks['cert']) == flat(cert) and flat(blocks['ca']) == flat(made.CA_FILE), f'{where}: Riseup\'s certificate, key and authority')
        check(k('login', own[0]['ticket'])['user'] == '' and k('place', own[0]['ticket'])['by'] == 'riseup', f'{where}: no login for Riseup')

        one = next(x for x in others if x['kind'] == 3)
        t = k('text', one['ticket'])['text']
        text, blocks = read_ovpn(t)
        file = base64.b64decode(next(c for c in lines if c[1].decode() == one['address'])[14]).decode().replace('\r', '')
        check(sorted(text) == sorted(['client', 'dev tun', 'nobind', f'remote {one["address"]} {one["ways"][0] // 2} tcp', 'cipher AES-128-CBC', 'data-ciphers AES-128-CBC', 'auth SHA1', 'remote-cert-tls server', 'verify-x509-name opengw.net name', 'auth-user-pass']), f'{where}: a relay\'s lines', text)
        check(all(flat(blocks[b]) == flat(re.search(rf'<{b}>(.*?)</{b}>', file, re.S).group(1)) for b in ('ca', 'cert', 'key')), f'{where}: a relay\'s certificates and key')
        r, r2 = k('login', one['ticket']), k('place', one['ticket'])
        check((r['user'], r['pass']) == ('vpn', 'vpn') and (r2['code'], r2['by']) == ('JP', 'university'), f'{where}: a relay\'s login and place')
        check(k('sound')['says'] == '', f'{where}: every server\'s text is made of known lines', k('sound')['says'])

        saved = p.saved.read_text(encoding='utf-8')
        json.loads(saved)
        # behind the first 400 letters is what the certificate does not show as well
        secret = flat(blocks['key']).split('-----')[2][400:]
        mine = flat(re.search(r'-----BEGIN RSA PRIVATE KEY-----(.*?)-----END', cert, re.S).group(1))[400:]
        check('PRIVATE KEY' not in saved and not any(x[i:i + 40] in saved for x in (secret, mine) for i in range(0, len(x) - 40, 7)) and len(saved) > 5000, f'{where}: no key in the file ({len(saved) // 1024} KB)')
        check([x.name for x in p.data.iterdir()] == ['free.json'], f'{where}: nothing else is left beside it')
    with p.talk() as k:
        again = k('rows')
        core = [sorted((x['kind'], x['address'], x['country'], x['city'], x['speed'], x['sessions'], x['ways']) for x in y['rows']) for y in (rows, again)]
        check(core[0] == core[1] and again['made'] == rows['made'] and again['pass_ends'] == rows['pass_ends'], f'{where}: the file gives the same again')
        texts = [k('text', x['ticket'])['text'] for x in again['rows'] if x['address'] == one['address']]
        check(t in texts, f'{where}: and the same text for a server')
        p.put(gateways=None, cert=None, ca=None, relays=None)
        r = k('load', 3000)
        check(r['says'] == '' and r['took'] < 300 and not k('loading')['loading'] and k('says')['says'] == '', f'{where}: a fresh list is not asked for again')


def section_lists():
    real_shape('real shape', dict(gateways=made.REAL_JSON, cert=made.cert_answer(), ca=made.CA_FILE, relays=csv(made.real_rows())), 'lists')
    if a.real:
        r = pathlib.Path(a.real)
        real_shape('real samples', dict(gateways=(r / 'eip-service.json.riseup').read_text(encoding='utf-8'), cert=(r / 'riseup-cert.pem').read_bytes(), ca=(r / 'riseup-ca.crt').read_bytes(), relays=(r / 'vpngate.csv').read_bytes()), 'real')
        # it holds a real key
        shutil.rmtree(WORK / 'real', ignore_errors=True)


def section_names():
    p = Place('names')
    with p.talk() as k:
        r = k('names')
        names = r['names']
        check(list(names.values()) == sorted(names.values(), key=str.lower), 'countries are in the order of their names')
        try:
            import tzdata
            tab = (pathlib.Path(tzdata.__file__).parent / 'zoneinfo' / 'iso3166.tab').read_text(encoding='utf-8')
            iso = {x.split('\t')[0]: x.split('\t')[1] for x in tab.splitlines() if x and x[0] != '#'}
            check(set(names) == set(iso) | {'XK'}, f'all {len(iso)} countries of ISO 3166 have a name', set(names) ^ set(iso))
            # where the two names have no word in common, somebody has to look
            odd = {c for c in iso if not set(re.findall(r'\w{3,}', iso[c].lower())) & set(re.findall(r'\w{3,}', names[c].lower()))}
            known = {'AX', 'CW', 'CD', 'CI', 'CZ', 'GB', 'RE', 'SZ', 'TL', 'TR', 'VA', 'BL', 'KN', 'LC', 'MF', 'PM', 'VC', 'CV', 'LA', 'FM', 'BQ', 'MO'}
            check(odd <= known, 'and it is the right one', {c: (iso[c], names[c]) for c in odd - known})
        except ImportError:
            print('skip the list of ISO 3166: no tzdata here')
        check(all(re.fullmatch(r"[A-Za-z' -]{4,40}", n) for n in names.values()), 'names are short and plain', [n for n in names.values() if not re.fullmatch(r"[A-Za-z' -]{4,40}", n)])
        check(sorted(r['not'].split()) == sorted('CN RU IR BY KP TM CU SY MM'.split()), 'the countries that are left out')


def section_parts():
    """Certificates, their end, names for the screen."""
    p = Place('parts')
    with p.talk() as k:
        bad = []
        for end in (NOW + DAY * 35, NOW + DAY * 0.01, made.datetime.datetime(2049, 12, 31, 23, 59, 59, tzinfo=made.datetime.timezone.utc), made.datetime.datetime(2050, 1, 1, tzinfo=made.datetime.timezone.utc),
                    made.datetime.datetime(2028, 2, 29, 12, tzinfo=made.datetime.timezone.utc), made.datetime.datetime(2100, 3, 1, tzinfo=made.datetime.timezone.utc), made.datetime.datetime(1999, 12, 31, 23, 59, 59, tzinfo=made.datetime.timezone.utc),
                    made.datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=made.datetime.timezone.utc)):
            for key in (made.RSA, made.EC):
                got = k('ends', p.file('c.pem', made.certificate(end, key=key)))['ends']
                if got != int(end.timestamp()):
                    bad.append((str(end), got))
        check(not bad, 'the end of a certificate, 2-digit years and 4-digit ones', bad)
        whole = made.certificate(NOW + DAY)
        body = base64.b64decode(''.join(whole.splitlines()[1:-1]))
        bad = []
        for n in range(0, len(body), 3):
            cut = '-----BEGIN CERTIFICATE-----\n' + base64.b64encode(body[:n]).decode() + '\n-----END CERTIFICATE-----\n'
            if k('ends', p.file('c.pem', cut))['ends'] != 0:
                bad.append(n)
        check(not bad, 'a certificate that is cut off has none', bad)
        r = random.Random(1)
        for _ in range(400):
            b = bytearray(body)
            for _ in range(r.randint(1, 4)):
                b[r.randrange(len(b))] = r.randrange(256)
            k('ends', p.file('c.pem', '-----BEGIN CERTIFICATE-----\n' + base64.b64encode(bytes(b)).decode() + '\n-----END CERTIFICATE-----\n'))
        check(True, '400 changed certificates ended nothing')

        def pem(text, key=False):
            return k('pem', p.file('c.pem', text), 'key' if key else '')['pem']
        both = made.cert_answer()
        check(flat(pem(both)) in flat(both) and 'PRIVATE' not in pem(both) and flat(pem(both, True)) in flat(both) and 'CERTIFICATE' not in pem(both, True), 'the certificate and the key out of one answer')
        check(all(flat(pem(x, True)) == flat(x) for x in (made.key_text(), made.key_text(new=True), made.key_text(made.EC), made.key_text(made.EC, True))), 'the usual kinds of key')
        check(pem(whole.replace('\n', '\r\n')) == whole and pem('hello\n' + whole + 'bye') == whole and pem(whole.replace('\n', ' \n  ')) == whole, 'line ends, spaces and words around it do not matter')
        lies = {
            'nothing': '', 'no end': whole[:-30], 'not base64': whole.replace('A', '!'), 'empty': '-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n',
            'only =': '-----BEGIN CERTIFICATE-----\n====\n-----END CERTIFICATE-----\n', 'text in it': '-----BEGIN CERTIFICATE-----\n' + base64.b64encode(b'up evil.exe\n' * 9).decode() + '\n-----END CERTIFICATE-----\n',
            'something after it': '-----BEGIN CERTIFICATE-----\n' + base64.b64encode(body + b'more').decode() + '\n-----END CERTIFICATE-----\n',
            'another label': whole.replace('CERTIFICATE', 'CERTIFICATE\nup evil'), 'three where two fit': whole * 3, 'a zero byte': whole.replace('M', '\0', 1), 'an encrypted key': made.key_text(new=True).replace('PRIVATE', 'ENCRYPTED PRIVATE'),
        }
        bad = [n for n, t in lies.items() if pem(t) != '' or pem(t, True) != '']
        check(not bad, f'{len(lies)} texts that are no certificate', bad)

        def clean(raw, most=40):
            return k('clean', p.file('c.txt', raw), most)['clean']
        want = {
            b'New York': 'New York', b"  Saint-Jean d'Arc, St. 1  ": "Saint-Jean d'Arc, St. 1", 'Zürich'.encode(): 'Zürich', 'Łódź'.encode(): 'Łódź', b'': '', b'<script>x</script>': 'scriptxscript',
            b'a\0b\x1b[31m\r\nc\x7f': 'ab31mc', b'\xff\xfe\xc3': '', b'ab\xc3': 'ab', '东京 Tokyo'.encode(): 'Tokyo', '\u202eevil\u200b'.encode(): 'evil', b'{"a":1}\\': 'a1', b'x' * 5000: 'x' * 40, ('é' * 30).encode(): 'é' * 20, (b'x' * 39 + 'é'.encode()): 'x' * 39,
        }
        bad = [(raw[:20], clean(raw)) for raw, t in want.items() if clean(raw) != t]
        check(not bad, f'{len(want)} names made fit for the screen', bad)


ADDRESSES = ('10.0.0.1 192.168.1.1 172.16.5.5 172.31.255.255 127.0.0.1 127.71.0.1 0.0.0.0 0.1.2.3 169.254.1.1 224.0.0.1 239.1.1.1 240.0.0.1 255.255.255.255 100.64.0.1 100.127.1.1 192.0.2.1 198.18.0.1 '
             '::1 ::ffff:10.0.0.1 fe80::1 fd00::1 2001:db8::1 2a01:4f8::1 1.2.3 1.2.3.4.5 256.1.1.1 1.2.3.4:80 0x1.2.3.4 1.2.3.-4 example.com localhost').split() + ['', ' ', '51.159.197.108 443', '51.159.197.108\n', '9' * 300, 'é', '51.159.197.108\nup evil']


def section_strangers():
    """Everything in the lists that could be wrong. No KNET_TEST: what counts outside counts here."""
    p = Place('strangers')
    good = gateway('51.159.197.108')
    with Talk() as k:
        def take(what, content):
            r = k('take', {'gateways': 0, 'cert': 1, 'ca': 2, 'relays': 3}[what], p.file('x', content))
            return r['good']

        def empty():
            # a list with one known server in the place of what is there
            assert take('gateways', eip([gateway('8.8.8.8')])) and take('relays', csv([row('8.8.4.4')])) and take('cert', made.cert_answer())

        def fine():
            return k('sound')['says'] == ''

        # --- Riseup's list
        bad = [x for x in ADDRESSES if take('gateways', eip([gateway(x)]))]
        check(not bad, f'{len(ADDRESSES)} addresses that no gateway may have', bad)
        T = [{'ports': ['1194'], 'protocols': ['udp'], 'type': 'openvpn'}]
        cases = {
            'an address that is a number': gateway(3281289216), 'no address': {n: v for n, v in good.items() if n != 'ip_address'}, 'a gateway that is a list': [good], 'a gateway that is a text': 'x', 'null': None,
            'a place that is not there': gateway('51.159.197.108', 'Atlantis'), 'no place': gateway('51.159.197.108', None), 'a place that is a number': gateway('51.159.197.108', 5),
            'no ways': gateway('51.159.197.108', capabilities={}), 'ways as text': gateway('51.159.197.108', capabilities={'transport': 'openvpn'}), 'no capabilities': gateway('51.159.197.108', capabilities=None),
            'only obfs4': gateway('51.159.197.108', capabilities={'transport': [dict(T[0], type='obfs4')]}),
            **{f'ports {x!r}': gateway('51.159.197.108', capabilities={'transport': [dict(T[0], ports=x)]}) for x in ([], ['0'], ['65536'], ['-1'], [-1], [99999999999999999], ['99999999999999999999'], ['1194 up evil'], ['x'], [1.5], [None], [[1194]], '1194', None, [' 1194'], ['1194\n'])},
            **{f'protocols {x!r}': gateway('51.159.197.108', capabilities={'transport': [dict(T[0], protocols=x)]}) for x in ([], ['sctp'], 'udp', None, [6], ['udp6'])},
        }
        bad = [n for n, g in cases.items() if take('gateways', eip([g]))]
        check(not bad, f'{len(cases)} gateways nobody can use', bad)
        L = json.loads(made.REAL_JSON)['locations']
        cases = {
            'no places': {}, 'places as a list': [L['Paris']], 'places as text': 'Paris', 'nothing for places': None, 'a place that is text': {'Paris': 'FR'},
            **{f'country {x!r}': {'Paris': dict(L['Paris'], country_code=x)} for x in ('', 'F', 'FRA', 'F1', '<b', 5, None, ['FR'], 'ZZ', 'CN', 'RU', 'ru', 'IR', 'BY', 'KP', 'TM', 'CU', 'SY', 'MM', 'é')},
        }
        bad = [n for n, x in cases.items() if take('gateways', eip([good], locations=x))]
        check(not bad, f'{len(cases)} lists of places that give no country, or one that is left out', bad)
        check(all(not take('gateways', x) for x in (b'', b'{', b'[]', b'null', b'"gateways"', b'{"gateways":[]}', b'{"gateways":{}}', b'<html>busy</html>', b'\0' * 1000, b'\xff' * 1000, b'{"a":' * 5000, b'[' * 100000, b'{"gateways":[' + b'[' * 100000, b'"' + b'\\' * 9999)), 'answers that are no list')
        empty()
        check(not take('gateways', eip([good], locations={'Paris': dict(L['Paris'], name='a\0b')})), 'a zero byte in a name: no list')
        name = dict(L['Paris'], name='<img src=x onerror=alert(1)>\u202e\x1b' + 'x' * 5000, country_code='fr')
        check(take('gateways', eip([good], locations={'Paris': name})) and servers(k, [1])[0]['city'] == 'img srcx onerroralert1' + 'x' * 18 and servers(k, [1])[0]['country'] == 'FR', 'a long name with marks in it is made fit', servers(k, [1])[0])
        broken = eip([good], locations={'Paris': dict(L['Paris'], name='PariXs')}).encode().replace(b'PariXs', b'Pari\xffs')
        check(not take('gateways', broken), 'text that is no UTF-8 is no list')
        many = gateway('51.159.197.108', capabilities={'transport': [{'ports': [str(x) for x in range(2000, 2300)], 'protocols': ['udp'] * 100, 'type': 'openvpn'}] * 10})
        r = take('gateways', eip([many, good]))
        check(r and fine() and all(len(x['ways']) <= 8 for x in servers(k, [1])), 'a gateway with 300 ports')
        ways = gateway('51.159.197.108', capabilities={'transport': [{'ports': [80, '53', '443', '1194', '443'], 'protocols': ['udp', 'tcp'], 'type': 'openvpn'}]})
        check(take('gateways', eip([ways])) and [(w // 2, w % 2) for w in servers(k, [1])[0]['ways']] == [(1194, 0), (53, 0), (80, 0), (443, 0), (1194, 1), (80, 1), (53, 1), (443, 1)], 'other ports come after the ones we like, each once', servers(k, [1])[0]['ways'])
        t0 = time.monotonic()
        check(take('gateways', eip([gateway(f'8.{i // 65536 % 100}.{i // 256 % 256}.{i % 256}') for i in range(2000)])) and len(servers(k, [1])) == 256 and fine(), f'2,000 gateways: 256 are kept ({time.monotonic() - t0:.1f} s)')
        r = k('rows')
        check(all(x['address'].startswith('8.') for x in r['rows'] if x['kind'] == 1 and x['state'] == 1), 'and they are of the last list')
        odd = {'cipher': 'none', 'data-ciphers': 'BF-CBC:NULL', 'auth': 'none\nup evil'}
        check(take('gateways', eip([good], openvpn_configuration=odd)) and {'cipher AES-256-GCM', 'data-ciphers AES-256-GCM', 'auth SHA512'} <= set(read_ovpn(text_of(k, '51.159.197.108'))[0]) and fine(), 'ciphers we do not know: Riseup\'s usual ones')
        odd = {'cipher': 'AES-128-GCM', 'data-ciphers': 'BF-CBC:CHACHA20-POLY1305:AES-128-GCM:evil', 'auth': 'SHA256', 'up': 'evil.exe', 'script-security': '3', 'plugin': 'evil.dll', 'route': '0.0.0.0'}
        check(take('gateways', eip([good], openvpn_configuration=odd)) and {'cipher AES-128-GCM', 'data-ciphers CHACHA20-POLY1305:AES-128-GCM', 'auth SHA256'} <= set(read_ovpn(text_of(k, '51.159.197.108'))[0]) and fine() and 'evil' not in text_of(k, '51.159.197.108'), 'ciphers we know are taken, other settings never')
        check(all(take('gateways', eip([good], openvpn_configuration=x)) and fine() for x in ({}, [], None, 'x', {'cipher': 5})), 'no settings at all')

        # --- the volunteers' list
        bad = [x for x in ADDRESSES if take('relays', csv([row(x)]))]
        check(not bad, f'{len(ADDRESSES)} addresses that no relay may have', bad)
        real = [x for x in ADDRESSES if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}|[0-9a-f:.]*::[0-9a-f:.]*', x) and x != '256.1.1.1']
        bad = [x for x in real if take('relays', csv([row('24.1.1.1', remote=x)]))]
        check(not bad and len(real) == 23, 'nor may its file send us there', bad)
        bad = [x for x in ADDRESSES if x not in real and take('relays', csv([row('24.1.1.1', remote=x)])) and 'remote 24.1.1.1 443 tcp\n' not in text_of(k, '24.1.1.1')]
        check(not bad and fine(), 'what is no address there never gets into the text', bad)
        check(not take('relays', csv([row('24.1.1.1', remote='24.1.1.2')])), 'a file for another server than the list says is not taken')
        check(take('relays', csv([row('24.1.1.1', remote='vpn1.opengw.net')])) and 'remote 24.1.1.1 443 tcp' in text_of(k, '24.1.1.1') and 'opengw.net ' not in text_of(k, '24.1.1.1').replace('verify-x509-name opengw.net name', ''), 'a name in the file is passed over: the address of the list counts')
        empty()
        cases = {f'port {x!r}': row('24.1.1.1', port=x) for x in (0, 65536, -1, 'x', '', '99999999999999999999', '443x', '1.5')}
        cases |= {f'country {x!r}': row('24.1.1.1', country=x) for x in ('', 'J', 'JPN', 'CN', 'RU', 'cn', 'IR', 'BY', 'KP', 'TM', 'CU', 'SY', 'MM', '<<', 'ZZ')}
        b64 = lambda x: base64.b64encode(x)  # noqa: E731
        ours = conf('24.1.1.1')
        lines = {
            'no authority': ours.replace(b'<ca>', b'#<xa>').replace(b'</ca>', b'#'), 'an authority that is not closed': ours.replace(b'</ca>', b''), 'an authority that is text': conf('24.1.1.1', ca='up evil.exe'),
            'a key without a certificate': conf('24.1.1.1', cert=''), 'a certificate without a key': conf('24.1.1.1', key=''), 'a key that is a certificate': conf('24.1.1.1', key=made.V_CERT),
            'no server': ours.replace(b'\r\nremote ', b'\r\n;remote '), 'no cipher': ours.replace(b'\r\ncipher ', b'\r\n;cipher ').replace(b'\r\ndata-ciphers', b'\r\n;').replace(b'\r\nauth ', b'\r\n;'),
            'a bridge': ours.replace(b'\r\ndev tun', b'\r\ndev tap'), 'an unknown block': ours + b'<tls-crypt>\r\nx\r\n</tls-crypt>\r\n', 'a connection block': ours + b'<connection>\r\nremote 10.0.0.1 80\r\n</connection>\r\n',
            'protocol sctp': conf('24.1.1.1', proto='sctp'), 'only zeros': b'\0' * 5000, 'only one line': b'x' * 60000, 'nothing': b'',
            **{f'the line {x}': ours + x.encode() + b'\r\n' for x in ('tls-auth ta.key', 'tls-crypt x', 'tls-crypt-v2 x', 'secret s.key', 'comp-lzo', 'compress lz4', 'fragment 1300', 'http-proxy 10.0.0.1 80', 'socks-proxy 10.0.0.1')},
            **{f'cipher {x}': ours.replace(b'\r\ncipher AES-128-CBC', b'\r\ncipher ' + x.encode()) for x in ('none', 'BF-CBC', 'NULL', 'AES-128-CBC:none')},
            **{f'auth {x}': ours.replace(b'\r\nauth SHA1', b'\r\nauth ' + x.encode()) for x in ('none', 'MD5')},
        }
        cases |= {n: row('24.1.1.1', file=b64(x)) for n, x in lines.items()}
        whole = b64(ours)
        cases |= {
            'a file that is no base64': row('24.1.1.1', file=b'!' * 5000), 'base64 with a mark in it': row('24.1.1.1', file=whole[:3000] + b'*' + whole[3001:]), 'half of the base64': row('24.1.1.1', file=whole[:len(whole) // 8 * 4]),
            'only =': row('24.1.1.1', file=b'=' * 5000), 'an enormous file': row('24.1.1.1', file=b64(ours + b'#' * 100000)), 'an empty file': row('24.1.1.1', file=b''), 'one cell too many': row('24.1.1.1').replace(b'\r\n', b',x\r\n'),
            'one cell too few': row('24.1.1.1').replace(b'2weeks,', b''), 'half a line': row('24.1.1.1')[:200], 'a comma in a name': row('24.1.1.1', operator=b'a,b'),
        }
        bad = [n for n, x in cases.items() if take('relays', csv([x]))]
        check(not bad, f'{len(cases)} relays that are not taken', bad)
        check(k('rows')['made'][3] > 0 and [x['address'] for x in servers(k, [2, 3])] == ['8.8.4.4'], 'and the list from before stays')

        evil = '\nup evil.exe\nscript-security 3\nplugin evil.dll\nconfig other.ovpn\ndown evil\nroute-up evil\ntls-verify evil\nipchange evil\nauth-user-pass C:/secret.txt\nroute 10.0.0.0 255.0.0.0\nremote 10.0.0.5 22\nlog-append C:/x\nca C:/x\n  up evil2\n\tup evil3\nsetenv x evil\npkcs11-providers evil.dll\nmanagement 127.0.0.1 5555\n'
        check(take('relays', csv([row('24.1.1.1', more=evil)])) and fine() and not re.search('evil|secret|10\\.0|C:/|5555', text_of(k, '24.1.1.1')), 'lines that would run something never reach the text', read_ovpn(text_of(k, '24.1.1.1'))[0])
        check(take('relays', csv([row('24.1.1.1', file=b64(ours.replace(b'\r\n', b'\n')))])) and take('relays', csv([row('24.1.1.1', file=b64(ours + b'x' * 30000 + b'\r\n' + bytes(range(256)) * 4))])) and fine(), 'line feeds only, a line of 30,000, bytes of all kinds')
        long = 'remote ' + '9' * 5000 + ' 1\r\n'
        check(not take('relays', csv([row('24.1.1.1', file=b64(ours.replace(b'\r\nremote ', b'\r\n' + long.encode() + b'remote ')))])), 'a first server name of 5,000 digits')
        check(take('relays', csv([row('24.1.1.1', cert='', key='')])) and '<cert>' not in text_of(k, '24.1.1.1') and fine(), 'a relay without a client certificate')
        old = [row('24.1.1.1', speed=x, sessions=y) for x, y in (('', ''), ('-5', '-5'), ('9' * 30, '9' * 30), ('1e9', '0x5'), ('100000000000000', '100000'))]
        check(all(take('relays', csv([x])) and fine() for x in old), 'speeds and sessions that are no numbers')
        head = '*vpn_servers\r\n#OpenVPN_ConfigData_Base64,CountryShort,IP\r\n'
        check(not take('relays', csv([whole + b',JP,24.1.1.1\r\n'], head)), 'the file must be the last cell')
        head = '#CountryShort,New,IP,OpenVPN_ConfigData_Base64\n'
        check(take('relays', csv([b'KR,?,24.1.1.9,' + whole.replace(whole, b64(conf('24.1.1.9'))) + b'\n'], head)) and [(x['address'], x['country'], x['kind']) for x in servers(k, [2, 3])] == [('24.1.1.9', 'KR', 2)], 'columns in another order, some of them gone')
        check(all(not take('relays', x) for x in (b'', b'*', b'#', b'<html>busy</html>', b'\0' * 100000, b'\xff' * 100000, b',' * 100000, b'\n' * 100000, b'\r' * 1000, b'*vpn_servers\r\n' + row('24.1.1.1'), csv([row('24.1.1.1')], '#HostName,Address\r\n'))), 'answers that are no list')
        t0 = time.monotonic()
        small = re.sub(rb'(?m)^[#;\r].*\n', b'', conf('24.1.1.1', ca=made.certificate(NOW + DAY, key=made.EC), cert='', key=''))
        mass = [row(f'24.{i // 65536}.{i // 256 % 256}.{i % 256}', file=b'x' * 200) for i in range(10000)] + [row(f'24.9.{i // 256 % 256}.{i % 256}', file=b64(small.replace(b'24.1.1.1', f'24.9.{i // 256 % 256}.{i % 256}'.encode()))) for i in range(400)]
        check(take('relays', csv(mass)) and len(servers(k, [2, 3])) == 256 and fine(), f'10,400 rows, 400 of them good: 256 are kept ({time.monotonic() - t0:.1f} s)', len(servers(k, [2, 3])))
        keys = [row(f'24.8.{i}.1', ca=made.certificate(NOW + DAY, f'n{i}', made.EC)) for i in range(200)]
        check(take('relays', csv(keys)) and k('rows')['texts'] <= 128 and 80 < len(servers(k, [2, 3])) < 128 and fine(), 'each with an authority of its own: as many as there is room for', (k('rows')['texts'], len(servers(k, [2, 3]))))
        check(take('cert', made.cert_answer(40, made.RSA2)) and take('ca', made.certificate(NOW + DAY, 'new', made.EC)) and take('gateways', eip([gateway('8.8.8.8')])), 'which never takes the room of Riseup\'s')
        check(take('relays', csv([row('24.7.0.1', ca=made.certificate(NOW + DAY, 'fresh', made.EC))])) and servers(k, [2, 3])[0]['address'] == '24.7.0.1', 'nor that of the next list')
        check(take('relays', csv([row('24.1.1.1', university=True), row('219.100.36.9', university=True), row('219.100.37.9', university=True), row('219.100.37.10')])) and sorted((x['address'], x['kind']) for x in servers(k, [2, 3])) == [('219.100.36.9', 2), ('219.100.37.10', 2), ('219.100.37.9', 3), ('24.1.1.1', 2)], 'the university is known by its words and its network')
        check(take('relays', csv([row('24.1.1.1', port=1), row('24.1.1.1', port=2), row('24.1.1.1', port=2)])) and len(servers(k, [2, 3])) == 2, 'one address with two ports is two servers')

    # --- the certificate and the authority
    with Talk() as k:
        assert take('gateways', eip([gateway('8.8.8.8')]))
        cases = {
            'nothing': '', 'a page': '<html>', 'no key': made.certificate(NOW + DAY * 30), 'no certificate': made.key_text(), 'one that has ended': made.cert_answer(-0.001), 'ended long ago': made.cert_answer(-9000),
            'a key that is cut off': made.cert_answer()[200:], 'two keys': made.key_text() + made.cert_answer(), 'five certificates': made.cert_answer() + made.certificate(NOW + DAY * 30) * 4,
        }
        bad = [n for n, x in cases.items() if take('cert', x)]
        check(not bad, f'{len(cases)} answers without a certificate we can use', bad)
        check(k('pick', '')['i'] == -1, 'without one Riseup\'s servers are not picked')
        check(take('cert', made.cert_answer(3)) and abs(k('rows')['pass_ends'] - (NOW + DAY * 3).timestamp()) < 2, 'one that is good for 3 days is taken')
        check(not any(take('ca', x) for x in ('', '<html>', made.key_text(), made.CA_FILE[:200], made.CA_FILE * 9)), 'authorities that are none')
        check(k('sound')['says'] == '', 'after all this everything is in order')


def text_of(k, address):
    return next((k('text', x['ticket'])['text'] for x in servers(k) if x['address'] == address), '')


def broken(what, name, content, step, rounds):
    """Cut anywhere, changed by the thousand."""
    p = Place('broken')
    with Talk() as k:
        for at in range(0, len(content), step):
            k('take', what, p.file('x', content[:at]))
        says = k('sound')['says']
        check(says == '', f'{name} cut off at {len(range(0, len(content), step))} places', says)
        r = k('fuzz', what, p.file('x', content), rounds, 11)
        check(r['says'] == '' and r['taken'] > 0, f'{rounds} changed copies of the {name}: {r["taken"]} taken, all in order', r)


def section_broken_gateways():
    broken(0, 'gateways', made.REAL_JSON.encode(), 23, 5000)


def section_broken_certificate():
    broken(1, 'certificate', made.cert_answer().encode(), 11, 5000)
    broken(2, 'authority', made.CA_FILE.encode(), 3, 5000)


def section_broken_relays():
    broken(3, 'relays', csv([row(f'24.2.0.{i}', 'JP' if i < 3 else 'KR', port=440 + i, university=i == 1) for i in range(4)]), 509, 3000)


def section_loading():
    """Side by side, each on its own, and when."""
    p = Place('loading').all(relays=[row('24.1.1.1'), row('24.1.1.2', 'KR')])
    p.put(gateways_ms=100, cert_ms=200, ca_ms=50, relays_ms=1500)
    with p.talk() as k:
        r = k('load', 5000)
        check(r['says'] == '' and 190 <= r['took'] < 700 + LATE, f'back as soon as Riseup can be used ({r["took"]} ms), side by side', r)
        c = k('countries')['countries']
        check(k('loading')['loading'] and [x['by'] for x in c] == ['riseup'] and k('says')['says'] == '', 'the volunteers\' list is still on its way')
        t = k('load', 5000)
        check(t['says'] == '' and t['took'] < 150, 'asked once more meanwhile: at once')
        settle(k)
        check([x['code'] for x in k('countries')['countries']] == ['FR', 'JP', 'KR'] and k('says')['says'] == '', 'then it is there')
        r = k('again', 5000)
        check(r['says'] == '' and r['took'] < 150, 'everything again only a minute later')
        k('later', 61000)
        p.put(relays=csv([row('24.1.1.3', 'SE')]))
        r = k('again', 5000)
        check(r['says'] == '' and r['took'] >= 1500 and not k('loading')['loading'] and [x['code'] for x in k('countries')['countries']] == ['FR', 'SE'], f'then all of it, waited for ({r["took"]} ms)', r)

    # the authority may take a second more, not longer
    p = Place('late').all().put(ca_ms=400)
    with p.talk() as k:
        r = k('load', 5000)
        check(395 <= r['took'] < 900 + LATE, f'the authority is waited for a little ({r["took"]} ms)', r)
    p = Place('later').all().put(ca_ms=3000)
    with p.talk() as k:
        r = k('load', 5000)
        check(950 <= r['took'] < 1500 + LATE, f'but not for long ({r["took"]} ms)', r)
        blocks = read_ovpn(text_of(k, '51.159.197.108'))[1]
        check(flat(blocks['ca']) == flat(made.CA_FILE), 'then the one that is built in serves')

    # each source alone
    other = made.certificate(NOW + DAY * 900, 'LEAP Root CA', made.EC)
    p = Place('ca').all().put(ca=other)
    with p.talk() as k:
        loaded(k)
        check(flat(read_ovpn(text_of(k, '51.159.197.108'))[1]['ca']) == flat(other), 'a new authority of Riseup\'s takes the place of the built-in one')
    with p.talk() as k:
        check(flat(read_ovpn(text_of(k, '51.159.197.108'))[1]['ca']) == flat(other), 'also after a start')
    p = Place('noca').all().put(ca=None)
    with p.talk() as k:
        check(loaded(k) == '' and flat(read_ovpn(text_of(k, '51.159.197.108'))[1]['ca']) == flat(made.CA_FILE) and k('says')['says'] == '', 'no authority: nothing stops')
    p = Place('norelays').all().put(relays=None)
    with p.talk() as k:
        says = loaded(k)
        s = k('says')['says']
        check(says == '' and [x['code'] for x in k('countries')['countries']] == ['FR'] and 'volunteers' in s and 'Riseup' in s and k('at')['at'] > 0, f'no list of the volunteers: "{s}"')
    for gone in ('gateways', 'cert'):
        p = Place('no' + gone).all().put(**{gone: None}, relays_ms=600)
        with p.talk() as k:
            r = k('load', 5000)
            s = k('says')['says']
            countries = [x['code'] for x in k('countries')['countries']]
            check(r['says'] == '' and r['took'] >= 590 and 'JP' in countries and k('known', 'JP')['known'] and k('pick', '')['i'] == -1 and 'Riseup' in s, f'no {gone}: the volunteers\' list is waited for and works. "{s}"', r)
    p = Place('nothing')
    with p.talk() as k:
        r = k('load', 5000)
        check('online' in r['says'] and r['took'] < 200 + LATE and k('pick', '')['i'] == -1 and k('at')['at'] == 0, f'nothing at all: "{r["says"]}"')
        p.all()
        r = k('load', 5000)
        check('online' in r['says'] and r['took'] < 200 + LATE, 'nobody was reached: they are left alone for some seconds', r)
        k('nudge')
        check(loaded(k) == '' and k('says')['says'] == '', 'the network changed, or the user asks: again at once')
    p = Place('nothing2')
    with p.talk() as k:
        k('load', 5000)
        p.all()
        k('later', 9000)
        early = k('load', 5000)['says']
        k('later', 4000)
        check('online' in early and loaded(k) == '' and k('says')['says'] == '', 'and by itself after 10 seconds and up to a quarter more', early)
    p = Place('nonsense').put(gateways='<html>', cert='<html>', ca='<html>', relays='<html>')
    with p.talk() as k:
        r = k('load', 5000)
        check(r['says'] != '' and 'online' not in r['says'], f'only nonsense: "{r["says"]}"')
        p.all()
        check(k('load', 5000)['says'] == r['says'] and k('again', 5000)['says'] == r['says'], 'a service that answers with nonsense is left alone for half a minute')
        k('later', 31000)
        check(loaded(k) == '', 'then it is asked again')
        for code, word in ((-1, 'online'), (-2, 'online'), (-3, 'date and time'), (-4, 'no usable answer'), (503, 'no usable answer')):
            k('failed', 0, code)
            s = k('says')['says']
            check(word not in s and 'older' not in s, f'a failure that changes nothing is not told ({code})', s)
    with Talk() as k:
        for code, word in ((-1, 'online'), (-2, 'online'), (-3, 'date and time'), (-4, 'no usable answer'), (503, 'no usable answer')):
            k('failed', 1, code)
            s = k('says')['says']
            check(word in s, f'"{s}" ({code})')
    p = Place('slow').all().put(gateways_ms=1200, cert_ms=1200, relays_ms=1200, ca_ms=1200)
    with p.talk() as k:
        r = k('load', 300)
        check(r['says'] != '' and 295 <= r['took'] < 500 + LATE, f'the limit is kept ({r["took"]} ms): "{r["says"]}"')
        r = k('load', 5000)
        check(r['says'] == '' and r['took'] < 1200 + LATE, 'and what comes later is not lost')

    # when it is asked for again
    p = Place('old').all(relays=[row('24.1.1.1')])
    with p.talk() as k:
        loaded(k)
        first = k('rows')
        p.all([gateway('51.159.197.109', 'Amsterdam')], [row('24.1.1.2', 'KR')]).put(gateways_ms=300, relays_ms=300)
        k('later', 0, 12 * 3600 - 60)
        loaded(k)
        check([x['code'] for x in k('countries')['countries']] == ['FR', 'JP'], 'a list of nearly 12 hours is still good')
        k('later', 0, 120)
        r = k('load', 5000)
        check(r['says'] == '' and r['took'] < 300 and k('loading')['loading'] and [x['code'] for x in k('countries')['countries']] == ['FR', 'JP'], 'an older one serves while the new one is fetched', r)
        settle(k)
        check([x['code'] for x in k('countries')['countries']] == ['NL', 'KR'] and k('rows')['pass_ends'] == first['pass_ends'], 'then the new one, and the same certificate')
        k('later', 0, 13 * 3600)
        p.put(gateways=None, relays=None, ca=None)
        old = k('at')['at']
        s = loaded(k)
        check(s == '' and [x['code'] for x in k('countries')['countries']] == ['NL', 'KR'] and k('at')['at'] == old and 'older' in k('says')['says'], f'when that fails the old one goes on being used: "{k("says")["says"]}"')
    # (days it still has, hours since it was fetched, is a new one asked for)
    for days, hours, asked in ((6.9, 13, True), (7.1, 13, False), (6.9, 11, False), (6.9, 0, False)):
        p = Place('cert').all().put(cert=made.cert_answer(days))
        with p.talk() as k:
            loaded(k)
            before = k('rows')['pass_ends']
            p.put(cert=made.cert_answer(35), cert_ms=300)
            # the lists get as old as the pass, and are fetched with it when they are due
            k('later', 0, hours * 3600)
            r = k('load', 5000)
            busy = k('loading')['loading']
            settle(k)
            renewed = k('rows')['pass_ends'] > before + 86400 * 20
            check(r['says'] == '' and renewed == asked, f'a certificate for {days} days more, fetched {hours} hours ago, is {"renewed" if asked else "kept"}', (r, busy))
    p = Place('ended').all()
    with p.talk() as k:
        loaded(k)
    text = p.saved.read_text(encoding='utf-8')
    cert = json.dumps(made.certificate(NOW - DAY))[1:-1].replace('/', '/')
    start = text.index('-----BEGIN CERTIFICATE', text.index('"text":"') if False else 0)
    del start
    p.saved.write_text(re.sub(r'-----BEGIN CERTIFICATE-----(?:(?!-----END).)*-----END CERTIFICATE-----\\n', lambda m: cert if 'MIID' in m.group(0)[:40] or 'MIIC' in m.group(0)[:40] else m.group(0), text), encoding='utf-8')
    p.put(cert_ms=300)
    with p.talk() as k:
        check(k('pick', '')['i'] == -1, 'a certificate that has ended is of no use')
        r = k('load', 5000)
        check(r['says'] == '' and 295 <= r['took'] < 900 + LATE and k('rows')['pass_ends'] > time.time(), f'and a new one is waited for ({r["took"]} ms)', r)


def section_patience():
    """A service that does not serve is asked more and more rarely, and Riseup for
    nothing but its list before the user said yes."""
    p = Place('patience').put(gateways='<html>', cert='<html>', ca='<html>', relays='<html>', gateways_ms=300)
    with p.talk() as k:
        # it is waited for when it is asked
        asked = lambda: k('load', 5000)['took'] >= 290
        check(asked(), 'nonsense from all of them')
        for seconds, name in ((30, 'half a minute'), (120, '2 minutes'), (600, '10 minutes'), (1800, 'half an hour'), (3600, 'an hour'), (3600, 'an hour once more')):
            k('later', seconds * 900)
            early = asked()
            k('later', seconds * 360)
            check(not early and asked(), f'asked again after {name}, and up to a quarter more', early)
        # the user's click does not help a service that answers
        check(k('again', 5000)['took'] < 150, 'not sooner because somebody clicks')
        p.all()
        k('later', 31000)
        check(k('again', 5000)['says'] == '' and k('pick', '')['i'] >= 0, 'but half a minute after its last answer, and then it works')
        # the list there is serves meanwhile, so nobody waits: is anything being fetched?
        def fetching():
            k('load', 5000)
            busy = k('loading')['loading']
            settle(k)
            return busy
        p.put(gateways='<html>', gateways_ms=300)
        k('later', 0, 13 * 3600)
        check(fetching(), 'a new list is due, and it is nonsense again')
        k('later', 27000)
        early = fetching()
        k('later', 11000)
        check(not early and fetching(), 'after one that worked the waiting starts at half a minute again', early)

    times = lambda: json.loads(p.saved.read_text(encoding='utf-8'))['lines'][0]
    p = Place('unasked').all().put(cert_ms=300, ca_ms=300)
    with p.talk() as k:
        k('allow', 'no')
        r = k('load', 5000)
        settle(k)
        t = times()
        check(r['says'] == '' and r['took'] < 250 and [x['code'] for x in k('countries')['countries']] == ['FR', 'JP'] and k('says')['says'] == '', 'before the yes: the countries are there, and nothing is missing', r)
        check(t['gateways'] > 0 and t['relays'] > 0 and (t['pass'], t['ca']) == (0, 0) and k('pick', '')['i'] == -1 and k('pick', 'FR')['i'] == -1, 'Riseup was asked for no pass, and none of its servers can be picked', t)
        check(k('known', 'JP')['known'] and k('known', 'FR')['known'], 'both kinds can be looked at')
        check(k('again', 5000)['took'] < 150 and times()['pass'] == 0, 'nor when the lists are asked for again')
        k('allow', 'yes')
        r = k('load', 5000)
        settle(k)
        t = times()
        check(r['says'] == '' and r['took'] >= 290 and t['pass'] > 0 and t['ca'] > 0 and k('pick', '')['i'] >= 0, f'after the yes the pass is fetched and waited for ({r["took"]} ms)', (r, t))
        k('allow', 'no')
        check(k('pick', '')['i'] == -1 and k('pick', 'FR')['i'] == -1, 'taken back: none of them is picked any more')


def section_file():
    """free.json as somebody or something left it."""
    p = Place('file').all([gateway('51.159.197.108'), gateway('51.159.197.109', 'Amsterdam')], [row('24.1.1.1', cert='', key=''), row('24.1.1.2', 'KR', university=True)])
    with p.talk() as k:
        loaded(k)
    good = p.saved.read_bytes()
    lines = good.split(b'\n')
    check(good.endswith(b'\n,{"is":"end"}]}') and all(json.loads(x.lstrip(b',')) for x in lines[1:-1]), f'the file has a line for each thing ({len(lines)})')

    def read(k, content):
        return k('read', p.file('data/x.json', content))['good']

    with p.talk() as k:
        check(len(servers(k)) == 4 and k('says')['says'] == '', 'it is read at the start')
    p.saved.unlink()
    with p.talk() as k:
        bad = [at for at in range(0, len(good), 41) if read(k, good[:at])]
        check(not bad and servers(k) == [] and k('at')['at'] == 0, f'cut off at {len(range(0, len(good), 41))} places it is no list', bad)
        odd = {'empty': b'', 'zeros': b'\0' * 9000, 'text': b'hello', 'another file': b'{"a":1}', 'no UTF-8': good.replace(b'Paris', b'Par\xffs'), 'huge': good + b' ' * 3000000, 'more after the end': good + b'\n,{"is":"end"}]}', 'a line that is none': good.replace(b'\n,{"is":"server"', b'\n,{"is":"servant"', 1), 'only the head': lines[0] + b'\n' + lines[-1]}
        got = {n: read(k, x) for n, x in odd.items()}
        check(servers(k) == [] and not any(v for n, v in got.items() if n != 'only the head'), 'nor is something else in its place', got)
        (p.data / 'folder.json').mkdir()
        check(not k('read', p.data / 'folder.json')['good'] and not k('read', p.data / 'missing.json')['good'], 'a folder with its name, or nothing')

        r = random.Random(7)
        taken = 0
        for i in range(700):
            b = bytearray(good)
            for _ in range(r.randint(1, 5)):
                at = r.randrange(len(b))
                kind = r.randrange(4)
                if kind == 0:
                    b[at] = r.randrange(32, 127)
                elif kind == 1:
                    b[at:at + r.randrange(60)] = b''
                elif kind == 2:
                    b[at:at] = b[at:at + r.randrange(60)]
                else:
                    b[at:at + 1] = r.choice([b'"', b'-', b'9' * 25, b'null', b'\\', b'}', b',', b'\n', b'[', b'1e5'])
            taken += read(k, bytes(b))
        check(k('sound')['says'] == '' and taken > 20, f'700 changed files: {taken} read, all in order', k('sound')['says'])
    with p.talk() as k:
        # times that cannot be
        for t in ('-1', '-9223372036854775808', '9223372036854775807', '99999999999', '1e5', '"x"', 'null', '{}'):
            old = re.search(rb'"gateways":(\d+)', good)[1]
            read(k, good.replace(b'"gateways":' + old, b'"gateways":' + t.encode()).replace(b'"relays":' + re.search(rb'"relays":(\d+)', good)[1], b'"relays":' + t.encode()))
            k('at')
            k('says')
            assert k('sound')['says'] == ''
        p.put(gateways=eip([gateway('8.8.8.1')]))
        read(k, good.replace(b'"gateways":' + old, b'"gateways":99999999999'))
        a0 = k('at')['at']
        k('load', 3000)
        settle(k)
        check(0 < a0 < time.time() - 43000 and [x['address'] for x in servers(k, [1])] == ['8.8.8.1'], 'a list from the future is due', (a0, servers(k, [1])))
        p.put(gateways=eip([gateway('51.159.197.108'), gateway('51.159.197.109', 'Amsterdam')]))
        p.saved.unlink()
        # what we never wrote: addresses at home, other countries, lines of their own
        def with_line(old, new):
            assert old in good
            return good.replace(old, new)
        read(k, with_line(b'51.159.197.108', b'192.168.1.1'))
        check([x['address'] for x in servers(k, [1])] == ['51.159.197.109'], 'an address at home is not taken from it either')
        read(k, with_line(b'"country":"KR"', b'"country":"RU"'))
        check([x['address'] for x in servers(k, [2, 3])] == ['24.1.1.1'], 'nor a country that is left out')
        read(k, with_line(b'cipher AES-128-CBC\\n', b'cipher AES-128-CBC\\nup evil.exe\\nplugin x\\n'))
        check(len(servers(k, [2, 3])) == 2 and 'evil' not in text_of(k, '24.1.1.1') + text_of(k, '24.1.1.2') and k('sound')['says'] == '', 'nor lines that would run something')
        hidden = re.findall(rb'"hidden":"([0-9a-f]+)"', good)
        check(len(hidden) == 2 and all(len(x) > 1000 for x in hidden), 'both keys are there, protected by Windows')
    with p.talk() as k:
        read(k, good.replace(hidden[0], b'00' * 900).replace(hidden[1], hidden[1][:-2] + b'00'))
        check(k('pick', '')['i'] == -1 and servers(k, [1]) != [], 'keys of another Windows user: the servers stay, a new certificate is needed')
        check(loaded(k) == '' and k('rows')['pass_ends'] > 0, 'which the next load brings')
    p.saved.write_bytes(good[:len(good) // 2])
    with p.talk() as k:
        check(k('at')['at'] == 0 and loaded(k) == '' and len(servers(k)) == 4 and p.saved.read_bytes()[-17:] == good[-17:], 'half a file at the start: a new list, and a whole file again')
    p.saved.unlink()
    p.saved.mkdir()
    with p.talk() as k:
        check(loaded(k) == '' and len(servers(k)) == 4, 'a file that cannot be written stops nothing')


def section_tickets():
    p = Place('tickets').all([gateway('51.159.197.108'), gateway('51.159.197.109')], [row('24.1.1.1')])
    with p.talk() as k:
        loaded(k)
        old = {x['address']: x['ticket'] for x in servers(k)}
        check(len(set(old.values())) == 3 and min(old.values()) >= 1024 and all(k('text', x)['text'] for x in old.values()), 'every server has its own number')
        k('later', 61000)
        p.all([gateway('51.159.197.109', 'Amsterdam'), gateway('51.159.197.110')], [row('24.1.1.1', speed=1000000)])
        k('again', 5000)
        new = {x['address']: x['ticket'] for x in servers(k)}
        check(new['51.159.197.109'] == old['51.159.197.109'] and new['24.1.1.1'] == old['24.1.1.1'] and new['51.159.197.110'] not in old.values(), 'it stays the same in a new list, and a new server gets a new one')
        r = k('place', old['51.159.197.108'])
        check(r['code'] == 'FR' and k('text', old['51.159.197.108'])['text'] != '' and k('place', old['51.159.197.109'])['code'] == 'NL', 'a server that is not in the list any more can still be asked about')
        given = {}
        for i in range(8):
            k('later', 61000)
            p.all([gateway(f'8.8.{i}.{n}') for n in range(200)])
            k('again', 5000)
            given |= {x['ticket']: x['address'] for x in servers(k, [1])}
        r = k('place', old['51.159.197.108'])
        check(len(given) == 1600 and r['code'] == 'FR' and f'remote 51.159.197.108 1194 udp\n' in k('text', old['51.159.197.108'])['text'], 'also much later, when somebody has asked about it')
        texts = {x: k('text', x)['text'] for x in given}
        gone = [x for x, t in texts.items() if t == '']
        check(500 < len(gone) < 1000 and all(f'remote {given[x]} 1194 udp\n' in t for x, t in texts.items() if t), f'numbers of {len(gone)} servers nobody asked about name nothing now, and no number names another server')
        one = gone[0]
        r = k('place', one)
        k('mark', one, 'bad')
        check((r['code'], r['city'], r['by']) == ('', '', '') and k('login', one)['user'] == '' and k('pick', 'XX', one)['i'] == -1, 'they have no place and no login')
        check(all(k('text', x)['text'] == '' and k('place', x)['by'] == '' for x in (0, 1, 5, 1023, 99999999, 10 ** 14)) and k('sound')['says'] == '', 'nor do numbers that were never given')


def section_pick():
    N = LAPTOP + '1.'
    up = [Udp(N + '1', delay=0.35), Udp(N + '2', delay=0.04), Udp(N + '3', delay=0.44), Udp(N + '4', 'silent')]
    p = Place('pick').all([near(N + '1'), near(N + '2'), near(N + '3', 'Amsterdam'), near(N + '4', 'Montreal')], [row('24.1.1.1', 'NL')])
    with p.talk() as k:
        loaded(k)
        where = {x['ticket']: x['address'] for x in servers(k)}

        def pick(country='', other=-1):
            r = k('pick', country, other)
            return where.get(r['i'], r['i']), r['took']
        got, took = pick()
        check(got == N + '2' and 30 <= took < 300 + LATE, f'the quickest gateway, at its answer ({took} ms)', (got, took))
        got, took = pick()
        check(got == N + '2' and took < 140 + LATE, 'at once again: those that are silent for longer than that are slower', (got, took))
        got, took = pick('nl')
        check(got == N + '3' and took < 640 + LATE, f'a country, while the first questions are still out ({took} ms)', (got, took))
        check([x.got for x in up[:2]] == [1, 1] and up[2].got <= 2 and all(x.wrong == 0 for x in up), 'each was asked once, with the right packet', [x.got for x in up])
        got, took = pick('CA')
        check(got == N + '4' and took < 1700 + LATE, f'nobody answers: a guess after {took} ms', (got, took))
        time.sleep(2)
        c = {x['code']: x for x in k('countries')['countries']}
        check(35 <= c['FR']['ms'] < 300 + LATE and 430 <= c['NL']['ms'] < 900 + LATE and c['CA']['ms'] is None and c['NL']['by'] == 'riseup' and c['NL']['servers'] == 1, 'the best times are shown', c)
        first = [x.got for x in up]
        k('later', 590000)
        got, took = pick()
        check(got == N + '2' and took < 150 and [x.got for x in up] == first, 'a time is good for 10 minutes', (got, took, first, [x.got for x in up]))
        k('later', 12000)
        check(pick()[0] == N + '2' and up[0].got > first[0], 'then it is taken again')
        time.sleep(0.6)
        two = next(t for t, x in where.items() if x == N + '2')
        k('mark', two, 'bad')
        check(pick()[0] == N + '1' and pick('FR')[0] == N + '1', 'one that failed is left alone')
        k('later', 290000)
        check(pick()[0] == N + '1', 'for 5 minutes')
        k('later', 11000)
        check(pick()[0] == N + '2', 'and no longer')
        k('mark', two, 'bad')
        k('mark', next(t for t, x in where.items() if x == N + '1'), 'bad')
        got = [pick('FR')[0] for _ in range(2)]
        check(got[0] in (N + '1', N + '2'), 'when all of a country failed they are all allowed again', got)
        k('mark', two, 'bad')
        k('mark', two, 'good')
        check(pick('FR')[0] == N + '2', 'one that works again is taken again')
        got = pick('FR', two)[0], pick('FR', next(t for t, x in where.items() if x == N + '1'))[0]
        check(got == (N + '1', N + '2'), 'another one than this', got)
        check(pick('CA', next(t for t, x in where.items() if x == N + '4'))[0] == -1 and pick('XX')[0] == -1 and pick('ZZZ')[0] == -1 and pick('JP')[0] == -1, 'no other one, and countries without a server')
        got = {pick('', t)[0] for t in where for _ in range(4)}
        check('24.1.1.1' not in got and len(got) >= 2, 'moving on goes round, but never to a volunteer', got)
    for x in up:
        x.end()

    # answers that are none
    N = LAPTOP + '2.'
    odd = [n for n in ODD if n not in ('good', 'second')]
    up = [Udp(N + str(i + 1), n) for i, n in enumerate(odd)] + [Udp(N + '99', delay=0.25)]
    p = Place('odd').all([near(N + str(i + 1)) for i in range(len(odd))] + [near(N + '99')], [])
    with p.talk() as k:
        loaded(k)
        r = k('pick', '')
        i = next(x['ticket'] for x in servers(k) if x['address'] == N + '99')
        time.sleep(2)
        ms = {x['address']: x['ms'] for x in servers(k)}
        check(r['i'] == i and 240 <= r['took'] < 420 + LATE and all(v == -2 for x, v in ms.items() if x != N + '99'), f'{len(odd)} kinds of wrong answers count as none', (r, ms))
    for x in up:
        x.end()

    # the first packet is lost
    N = LAPTOP + '3.'
    up = [Udp(N + '1', 'second')]
    p = Place('lost').all([near(N + '1')], [])
    with p.talk() as k:
        loaded(k)
        r = k('pick', 'FR')
        check(480 <= r['took'] < 1300 + LATE and up[0].got == 2 and servers(k)[0]['ms'] >= 480, f'a lost packet is sent once more ({r["took"]} ms)', r)
    up[0].end()

    # UDP does not get through: TCP is asked on the first two ports
    N = LAPTOP + '4.'
    ports = [27194, 27195, 27196]
    for n, port in enumerate(ports):
        up = [Udp(N + '1', 'silent'), Udp(N + '2', 'silent'), Tcp(N + '2', port)]
        both = [near(N + '1'), near(N + '2')]
        for g in both:
            g['capabilities']['transport'][0].update(ports=[str(x) for x in ports], protocols=['udp', 'tcp'])
        p = Place('hotel').all(both, [])
        with p.talk() as k:
            loaded(k)
            r = k('pick', '')
            got = next((x for x in servers(k) if x['ticket'] == r['i']), {})
            remotes = [x.removeprefix(f'remote {N}2 ') for x in k('text', r['i'])['text'].splitlines() if x.startswith('remote ')]
            udp = [f'{x} udp' for x in ports]
            if n < 2:
                want = [f'{port} tcp'] + [f'{x} tcp' for x in ports if x != port] + udp
                check(got.get('address') == N + '2' and 690 <= r['took'] < 1100 + LATE and remotes == want, f'where only TCP {"on the second port " * n}gets through it is found after {r["took"]} ms, and comes first in the text', (r, remotes))
                other = next(x['ticket'] for x in servers(k) if x['address'] == N + '1')
                check([x for x in k('text', other)['text'].splitlines() if x.startswith('remote ')][0].endswith('udp'), 'not in the text of the others')
            else:
                check(got and 1300 < r['took'] < 1800 + LATE, f'nothing gets through: a guess after {r["took"]} ms', r)
                check(all(x['ms'] == -2 for x in servers(k)), 'and nobody has a time')
                other = [k('pick', c, r['i'])['i'] for c in ('', 'FR')]
                check(other == [-1, -1], 'a guess is not good enough to leave one that works', other)
                k('mark', r['i'], 'bad')
                other = k('pick', 'FR', r['i'])['i']
                check(other > 0 and other != r['i'], 'but it is when that one failed', other)
        for x in up:
            x.end()

    # the PC sleeps while the answers are on their way
    N = LAPTOP + '11.'
    up = [Udp(N + '1', delay=0.3)]
    p = Place('sleep').all([near(LAPTOP + '11.99')], [row(N + '1', 'KR', proto='udp', port=27194)])
    with p.talk() as k:
        loaded(k)
        got = []
        t = threading.Thread(target=lambda: got.append(k('pick', 'KR')))
        t.start()
        while not up[0].got and t.is_alive():
            time.sleep(0.001)
        nt = ctypes.WinDLL('ntdll')
        for f in (nt.NtSuspendProcess, nt.NtResumeProcess):
            f.argtypes = [ctypes.c_void_p]
        nt.NtSuspendProcess(int(k.p._handle))
        time.sleep(2)
        nt.NtResumeProcess(int(k.p._handle))
        t.join(5)
        check(got and got[0]['i'] > 0 and got[0]['took'] > 1900, 'an answer that came while the program was held up still counts', got)
    up[0].end()


def section_some():
    """Some times are known, others not: the best one may be among those nobody has asked yet."""
    N = LAPTOP + '9.'
    up = [Udp(N + '1', delay=0.005), Udp(N + '2', delay=0.25), Udp(N + '3', 'silent'), Udp(N + '4', delay=0.5)]
    p = Place('some').all([near(N + '1'), near(N + '2', 'Amsterdam'), near(N + '3', 'Montreal'), near(N + '4', 'Miami')], [])
    with p.talk() as k:
        loaded(k)
        where = {x['ticket']: x['address'] for x in servers(k)}

        def pick(country='', other=-1):
            r = k('pick', country, other)
            return where.get(r['i'], r['i']), r['took']
        got = pick('NL')[0]
        r = pick()
        check(got == N + '2' and r[0] == N + '1' and r[1] < 240 + LATE, f'a country first, then the fastest: the others are asked before it is said ({r[1]} ms)', (got, r))
        time.sleep(2)
        asked = [x.got for x in up]
        r = [pick()[0], pick('NL')[0], pick('US')[0]]
        check(r == [N + '1', N + '2', N + '4'] and [x.got for x in up] == asked, 'when all are known nobody is asked again', (r, asked, [x.got for x in up]))
        k('later', 601000)
        pick('US')
        r = pick()
        check(r[0] == N + '1' and r[1] < 240 + LATE, 'the same when only one time is still good', r)
        time.sleep(2)
        # Paris fails: what is left is known, and one of them is silent
        k('mark', next(t for t, x in where.items() if x == N + '1'), 'bad')
        r = pick()
        check(r[0] == N + '2' and r[1] < 150, 'a gateway that failed is no reason to ask', r)
    for x in up:
        x.end()
    up = [Udp(N + '2', delay=0.2), Udp(N + '3', 'silent'), Udp(N + '4', delay=0.5)]
    p = Place('some2').all([near(N + '2', 'Amsterdam'), near(N + '3', 'Montreal'), near(N + '4', 'Miami')], [])
    with p.talk() as k:
        loaded(k)
        i = k('pick', 'NL')['i']
        r = k('pick', '')
        check(r['i'] == i and r['took'] < 450 + LATE, f'those that are slower or silent do not hold it up ({r["took"]} ms)', r)
    for x in up:
        x.end()
    # 16 relays are asked at once, the good one is behind them
    N = LAPTOP + '10.'
    up = [Udp(f'{N}{i}', delay=0.06) for i in range(1, 21)]
    p = Place('some3').all([near(LAPTOP + '9.99')], [row(f'{N}{i}', 'KR', proto='udp', port=27194, speed=30000000 if i < 20 else 10000000, sessions=20 if i < 20 else 0) for i in range(1, 21)])
    with p.talk() as k:
        loaded(k)
        k('pick', 'KR')
        first = sum(1 for x in up if x.got)
        time.sleep(0.6)
        r = k('pick', 'KR')
        time.sleep(0.6)
        check(first == 16 and [x.got for x in up] == [1] * 20 and r['i'] > 0 and r['took'] < 400 + LATE, f'of a country with more than 16 relays the next pick asks the rest, and nobody twice ({r["took"]} ms)', (first, [x.got for x in up], r))
        r = k('pick', 'KR')
        check(r['took'] < 150 and [x.got for x in up] == [1] * 20, 'then nobody', r)
    for x in up:
        x.end()
    # the PC was carried to a network that lets no UDP through
    N = LAPTOP + '12.'
    up = [Udp(N + '1', delay=0.01), Udp(N + '2', delay=0.1)]
    p = Place('moved').all([near(N + '1', protocols=('udp', 'tcp')), near(N + '2', 'Amsterdam', protocols=('udp', 'tcp'))], [])
    with p.talk() as k:
        loaded(k)
        paris = k('pick', '')['i']
        time.sleep(0.6)
        k('later', 60000)
        for x in up:
            x.how = 'silent'
        up.append(Tcp(N + '2', 27194))
        r = k('pick', '')
        check(r['i'] == paris and r['took'] < 150, 'a minute later the times still count', r)
        k('mark', paris, 'bad')
        r = k('pick', '')
        first = next((x for x in k('text', r['i'])['text'].splitlines() if x.startswith('remote ')), '')
        check(first == f'remote {N}2 27194 tcp' and r['took'] < 1300 + LATE, f'when a server fails they count no more: all are asked again, and the way over TCP is found ({r["took"]} ms)', (r, first))
        k('later', 5000)
        k('mark', r['i'], 'bad')
        k('mark', paris, 'good')
        asked = up[0].got
        r = k('pick', '')
        check(r['i'] == paris and up[0].got > asked, 'one whose time is from before that is asked before it is tried again', (r, asked))
    for x in up:
        x.end()


def section_home():
    """The fastest is not in the user's own country when there is a choice."""
    N = LAPTOP + '13.'
    cities = {'Paris': 0.4, 'Montreal': 0.22, 'Miami': 0.1}
    code = {'Paris': 'FR', 'Montreal': 'CA', 'Miami': 'US'}

    class Scene:
        """silent: these cities do not answer. gone: these are not in the list."""

        def __init__(self, silent=(), gone=(), home='US', more=(), protocols=('udp',)):
            here = [c for c in cities if c not in gone] + list(more)
            self.up = {c: Udp(f'{N}{i + 1}', 'silent' if c in silent else 'good', cities.get(c, 0.02)) for i, c in enumerate(here)}
            self.p = Place('home').all([near(f'{N}{i + 1}', c, protocols=protocols) for i, c in enumerate(here)], [row(N + '99', 'KR')])
            self.k = self.p.talk()
            loaded(self.k)
            self.home = self.k('home', home)['home']
            self.city = {x['ticket']: x['city'] for x in servers(self.k, [1])}
            self.number = {c: t for t, c in self.city.items()}

        def pick(self, country='', other=None):
            r = self.k('pick', country, self.number[other] if other else -1)
            return self.city.get(r['i'], r['i']), r['took']

        def bad(self, *who):
            for c in who:
                self.k('mark', self.number[c], 'bad')

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.k.__exit__()
            for x in self.up.values():
                x.end()

    with Scene() as s:
        r = s.pick()
        check(s.home == 'US' and r[0] == 'Montreal' and 210 <= r[1] < 600 + LATE, f'at home in the US: the fastest is in Montreal, not in Miami ({r[1]} ms)', r)
        check(s.up['Miami'].got == 0, 'and Miami was not even asked', s.up['Miami'].got)
        r = s.pick('US')
        check(r[0] == 'Miami', 'by its name the US is still Miami', r)
        time.sleep(0.6)
        r = [s.pick()[0] for _ in range(3)]
        check(r == ['Montreal'] * 3, 'also when all times are known, and Miami\'s is the best', r)
        r = [s.pick('', 'Montreal')[0], s.pick('', 'Paris')[0], s.pick('', 'Miami')[0]]
        check(r[0] == 'Paris' and r[1] == 'Montreal' and r[2] in ('Paris', 'Montreal'), 'a new address is abroad as well', r)
        s.bad('Montreal')
        r = s.pick()
        check(r[0] == 'Paris', 'Montreal failed: Paris, though it is slower', r)
        r = s.pick('', 'Paris')
        check(r[0] == -1, 'no other one abroad: better to stay in Paris than to go home', r)
        s.bad('Paris')
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 300, 'both abroad failed: Miami at once', r)
        r = s.pick('', 'Paris')
        check(r[0] == 'Miami', 'also away from one that failed', r)
        s.k('later', 301000)
        check(s.pick()[0] == 'Montreal', 'after 5 minutes abroad again')
        s.bad('Paris', 'Montreal', 'Miami')
        r = s.pick()
        check(r[0] in ('Montreal', 'Paris'), 'all failed: all are allowed again, and abroad comes first', r)
        check(s.k('home', '')['home'] == '' and s.k('home', 'us')['home'] == 'US' and all(s.k('home', x)['home'] == '' for x in ('XX', 'USA', 'U', 'Ã©', '--', '1')), 'letters that are no country count as not known')
        r = s.pick()
        time.sleep(0.6)
        r = s.pick()
        check(r[0] == 'Miami', 'not known: the fastest of all', r)
        s.k('home', 'DE')
        check(s.pick()[0] == 'Miami', 'a home where Riseup has nothing changes nothing')
        s.k('home', 'CA')
        check(s.pick()[0] == 'Miami' and s.pick('CA')[0] == 'Montreal', 'at home in Canada: Miami, and Montreal by its name')
    with Scene(home='') as s:
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 600 + LATE, 'without a home all are asked at once, as before', r)
    with Scene(silent=('Paris', 'Montreal')) as s:
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 1700 + LATE, f'nobody abroad answers: Miami after {r[1]} ms', r)
        check(s.k('countries')['countries'][-2]['ms'] is not None, 'and its time is known')
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 1700 + LATE, 'and again', r)
        r = s.pick('', 'Miami')
        check(r[0] == -1 and r[1] < 1700 + LATE, 'another one than Miami: there is none now', r)
        s.bad('Miami')
        r = s.pick('', 'Miami')
        check(r[0] in ('Paris', 'Montreal') and r[1] < 1700, 'but when Miami failed: a guess abroad', r)
    with Scene(silent=('Montreal',)) as s:
        r = s.pick('', 'Paris')
        check(r[0] == -1 and r[1] < 1700 + LATE and s.up['Miami'].got == 0, 'another one than Paris, and Montreal is silent: better to stay; Miami is not asked', (r, s.up['Miami'].got))
        s.bad('Paris')
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 1700 + LATE, f'one abroad failed, the other is silent: Miami after {r[1]} ms', r)
    with Scene(silent=('Paris', 'Montreal', 'Miami')) as s:
        r = s.pick()
        check(r[0] in ('Paris', 'Montreal') and r[1] < 1700 + LATE, f'nobody answers at all: a guess abroad after {r[1]} ms', r)
    with Scene(gone=('Paris', 'Montreal')) as s:
        r = s.pick()
        check(r[0] == 'Miami' and r[1] < 600 + LATE, f'only Miami is in the list: Miami, without waiting ({r[1]} ms)', r)
        check(s.pick('', 'Miami')[0] == -1, 'and no other one')
    # another country's only server is slow: it still counts
    with Scene(gone=('Montreal',)) as s:
        s.up['Paris'].delay = 0.8
        r = s.pick()
        check(r[0] == 'Paris' and 790 <= r[1] < 1500 + LATE, f'a slow one abroad is better than a quick one at home ({r[1]} ms)', r)
    # UDP does not get through, abroad there is TCP
    with Scene(silent=('Paris', 'Montreal'), protocols=('udp', 'tcp')) as s:
        t = Tcp(N + '2', 27194)
        r = s.pick()
        check(r[0] == 'Montreal' and r[1] < 1500 + LATE, f'abroad only by TCP: Montreal after {r[1]} ms', r)
        t.end()


def section_volunteers():
    N = LAPTOP + '5.'
    kinds = [('1', dict(speed=20000000, sessions=50), 0.1), ('2', dict(speed=900000000, sessions=5), 0.15), ('3', dict(speed=1000000, sessions=0), 0.1), ('4', dict(speed=50000000, sessions=90, university=True), 0.2), ('5', dict(speed=50000000, sessions=10, university=True), 0.15)]
    up = [Udp(N + n, delay=d) for n, _, d in kinds] + [Udp(N + '6', 'silent'), Tcp(N + '7'), Udp(N + '20', delay=0.1), Udp(N + '21', delay=0.12), Udp(N + '22', delay=0.1)]
    rows = [row(N + n, proto='udp', port=27194, **m) for n, m, _ in kinds] + [row(N + '6', 'SE', proto='udp', port=27194), row(N + '7', 'LV', port=27443), row(N + '8', 'LV', port=27443),
            row(N + '20', 'KR', proto='udp', port=27194, speed=20000000, sessions=100), row(N + '21', 'KR', proto='udp', port=27194, speed=100000000, sessions=2), row(N + '22', 'KR', proto='udp', port=27194, speed=900000, sessions=2)]
    p = Place('volunteers').all([near(LAPTOP + '5.99')], rows)
    with p.talk() as k:
        loaded(k)
        where = {x['ticket']: x['address'].removeprefix(N) for x in servers(k)}
        number = {v: t for t, v in where.items()}

        def pick(country, other=-1):
            r = k('pick', country, other)
            return where.get(r['i'], r['i']), r['took']
        got, took = pick('JP')
        check(got == '2' and took < 420 + LATE, f'in Japan the volunteer with speed to spare, not the university\'s own ({took} ms)', (got, took))
        check(k('place', number['5'])['by'] == 'university' and k('place', number['1'])['by'] == 'volunteer', 'which are called so')
        k('mark', number['2'], 'bad')
        k('later', 300000)
        time.sleep(0.6)
        check(pick('JP')[0] in '13', 'a relay that failed is left alone')
        k('later', 3300000 - 100000)
        check(pick('JP')[0] in '13', 'for an hour')
        k('later', 110000)
        check(pick('JP')[0] == '2', 'and no longer')
        for n in '123':
            k('mark', number[n], 'bad')
        check(pick('JP')[0] == '5', 'the university\'s own are for academic use: only when no volunteer is left, the less busy one')
        got, took = pick('KR')
        check(got == '21', 'time, speed and sessions together', got)
        got, took = pick('LV')
        check(got == '7' and took < 1700 + LATE, f'relays over TCP: the one that takes a connection ({took} ms)', (got, took))
        got, took = pick('SE')
        check(got == -1 and 1300 < took < 1800 + LATE and k('known', 'SE')['known'], f'none of them answers: -1 after {took} ms, and the country is known', (got, took))
        text = k('text', number['20'])['text'].splitlines()
        check(f'remote {N}20 27194 udp' in text and 'auth-user-pass' in text, 'a relay over UDP')
        t0 = pick('KR', number['21'])[0]
        k('mark', number['20'], 'good')
        check(t0 in ('20', '22'), 'another one than this', t0)
    for x in up:
        x.end()

    # many of them
    N = LAPTOP + '6.'
    up = [Udp(f'{N}{i}', 'good' if i == 40 else 'silent') for i in range(1, 41)]
    p = Place('many').all([near(LAPTOP + '5.99')], [row(f'{N}{i}', 'KR', proto='udp', port=27194, speed=10000000 * (41 - i)) for i in range(1, 41)])
    with p.talk() as k:
        loaded(k)
        got = [k('pick', 'KR')]
        asked = sum(1 for x in up if x.got)
        check(got[0]['i'] == -1 and asked == 16, f'16 relays are asked at once ({asked})', got)
        got += [k('pick', 'KR'), k('pick', 'KR')]
        check(got[1]['i'] == -1 and got[2]['i'] > 0 and sum(1 for x in up if x.got) == 40, 'then the next ones, until one answers', (got, sum(1 for x in up if x.got)))
        check(max(x.got for x in up) <= 4, 'nobody is asked more than he must be', [x.got for x in up])
    for x in up:
        x.end()


def section_crowd():
    N = LAPTOP + '7.'
    up = [Udp(f'{N}{i}', delay=0.001 * i) for i in range(1, 13)] + [Tcp(N + '13')]
    p = Place('crowd').all([near(f'{N}{i}', ['Paris', 'Amsterdam', 'Miami'][i % 3]) for i in range(1, 7)], [row(f'{N}{i}', 'JP' if i % 2 else 'KR', proto='udp', port=27194, university=i == 7) for i in range(7, 13)] + [row(N + '13', 'KR', port=27443)])
    p.put(relays_ms=30, gateways_ms=10)
    with p.talk() as k:
        loaded(k)
        r = k('crowd', 16, 5000)
        check(r['bad'] == 0 and r['says'] == '' and r['calls'] > 300, f'16 threads for 5 seconds: {r["calls"]} calls', r)
        settle(k)
        time.sleep(2)
        json.loads(p.saved.read_text(encoding='utf-8'))
        before = k('memory')['kb']
        r = k('crowd', 16, 3000)
        settle(k)
        time.sleep(2)
        after = k('memory')['kb']
        check(r['bad'] == 0 and after - before < 4000, f'and {after - before} KB more after {r["calls"]} calls more', (before, after))
    for x in up:
        x.end()


def section_memory():
    p = Place('memory').all()
    lists = [p.file(f'g{i}', eip([gateway(f'8.8.{i}.{n}') for n in range(20)])) for i in range(2)]
    certs = [p.file(f'c{i}', made.cert_answer(30 + i)) for i in range(2)]
    relays = [p.file(f'r{i}', csv([row(f'24.{i}.0.{n}', ca=made.V_CA if n else made.certificate(NOW + DAY * (i + 5), key=made.EC)) for n in range(20)])) for i in range(2)]
    with p.talk() as k:
        loaded(k)
        saved = p.saved

        def turn(i):
            k('take', 0, lists[i % 2])
            k('take', 1, certs[i % 2])
            k('take', 3, relays[i % 2])
            k('read', saved)
            for x in servers(k)[:3]:
                k('text', x['ticket'])
            k('countries')
        for i in range(60):
            turn(i)
        before = k('memory')['kb']
        for i in range(300):
            turn(i)
        after = k('memory')['kb']
        check(after - before < 1500, f'{after - before} KB more after 300 loads of each list, certificate and file', (before, after))
        for i in range(20):
            k('later', 61000)
            k('again', 5000)
        before = k('memory')['kb']
        for i in range(100):
            k('later', 61000)
            k('again', 5000)
        after = k('memory')['kb']
        # the heap grows by a step or two and then stays (seen over 1,600 times)
        check(after - before < 4000, f'{after - before} KB more after everything was fetched and saved 100 times', (before, after))
    N = LAPTOP + '8.'
    up = [Udp(N + '1'), Udp(N + '2'), Tcp(N + '3')]
    p = Place('picks').all([near(N + '1')], [row(N + '2', 'KR', proto='udp', port=27194), row(N + '3', 'JP', port=27443)])
    with p.talk() as k:
        loaded(k)

        def turn():
            k('later', 700000)
            return [k('pick', c)['i'] > 0 for c in ('', 'KR', 'JP')]
        for i in range(30):
            turn()
        before = k('memory')['kb']
        good = sum(sum(turn()) for i in range(200))
        after = k('memory')['kb']
        check(good == 600 and after - before < 400, f'{after - before} KB more after 600 picks that measured', (good, before, after))
    for x in up:
        x.end()


def section_offline():
    """A build in which there is no way out of the PC."""
    p = Place('offline')
    k = Talk(None, a.offline)
    with k:
        k('open', p.data)
        r = k('load', 20000)
        check('online' in r['says'] and r['took'] < 1000 + LATE, f'offline: "{r["says"]}" after {r["took"]} ms', r)
        check(k('take', 0, p.file('g', eip([gateway('51.159.197.108')])))['good'] and k('take', 1, p.file('c', made.cert_answer()))['good'] and k('take', 3, p.file('r', csv([row('24.1.1.1')])))['good'], 'with older lists')
        r = [k('pick', ''), k('pick', 'FR'), k('pick', 'JP')]
        check(all(x['i'] > 0 and x['took'] < 300 for x in r), 'a server is named at once: nothing can be measured', r)
        check(k('load', 5000)['says'] == '' and all(x['ms'] == -1 for x in servers(k)), 'and nothing is said about the servers')


def section_windows():
    """The volunteers' list comes through Windows, which checks who answers."""
    N = LAPTOP + '14.'
    p = Place('windows')
    files = p.dir / 'key.pem', p.dir / 'cert.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', files[0], '-out', files[1], '-days', '2', '-subj', '/CN=' + N + '1', '-addext', 'subjectAltName=IP:' + N + '1'],
                   check=True, capture_output=True, env=dict(os.environ, MSYS_NO_PATHCONV='1'), creationflags=subprocess.CREATE_NO_WINDOW)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(files[1], files[0])
    asked = []

    def serve(s):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                with tls.wrap_socket(c, server_side=True) as t:
                    asked.append(t.recv(1000))
            except OSError:
                pass
    s = socket.create_server((N + '1', 27443))
    threading.Thread(target=serve, args=(s,), daemon=True).start()
    # connections are taken by Windows, and nobody ever reads from them
    mute = socket.create_server((N + '2', 27443))
    with p.talk() as k:
        r = k('windows', N + '1', 27443, 8000)
        check(r['status'] == -3 and r['n'] == 0 and asked == [], 'a certificate that nobody vouches for: nothing is asked', (r, asked))
        r = k('windows', N + '2', 27443, 1500)
        check(r['status'] == -2 and 1400 < r['took'] < 12000, f'a server that says nothing: too slow, after {r["took"]} ms', r)
        r = k('windows', N + '3', 27443, 5000)
        check(r['status'] == -1, f'nobody there: no connection, after {r["took"]} ms', r)
    s.close()
    mute.close()


# these only compute: they run beside the others
BESIDE = ['parts', 'strangers', 'broken_gateways', 'broken_certificate', 'broken_relays', 'file', 'memory']


def main():
    global GOOD
    names = [n.removeprefix('section_') for n in globals() if n.startswith('section_')]
    WORK.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    beside = []
    if not a.sections:
        names = [n for n in names if n not in BESIDE]
        beside = [subprocess.Popen([sys.executable, '-u', __file__, '--exe', a.exe, '--offline', a.offline, n], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', env=dict(os.environ, PYTHONIOENCODING='utf-8')) for n in BESIDE]
    for name in a.sections or names:
        t = time.monotonic()
        print(f'--- {name}', flush=True)
        try:
            globals()['section_' + name]()
        except Exception as e:  # noqa: BLE001 - a program that ended is a failure like another
            check(False, f'{name} ran to its end', f'{type(e).__name__}: {e} at line {e.__traceback__.tb_next.tb_lineno if e.__traceback__.tb_next else "?"}')
        print(f'     {time.monotonic() - t:.1f} s', flush=True)
    for name, p in zip(BESIDE, beside):
        out = p.communicate()[0].splitlines()
        print('\n'.join(out[:-1]), flush=True)
        sums = re.fullmatch(r'(\d+) good, (\d+) failed, \d+ s', out[-1] if out else '')
        if sums and p.returncode == (1 if int(sums[2]) else 0):
            GOOD += int(sums[1])
            FAILED.extend([name] * int(sums[2]))
        else:
            check(False, f'{name} ran to its end', '\n'.join(out[-5:]))
    shutil.rmtree(WORK, ignore_errors=True)
    print(f'{GOOD} good, {len(FAILED)} failed, {time.monotonic() - start:.0f} s', flush=True)
    sys.exit(1 if FAILED else 0)


main()
