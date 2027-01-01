# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Builds the logic modules into a runner and checks them against Python.
Run: python test.py     (from anywhere; about a minute)
A module under test is copied into src/, so break a copy to see it fail."""
import base64, hashlib, ipaddress as ip, os, random, re, shutil, subprocess, sys, time, collections, csv

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
TOOLS = os.environ.get('KNET_TOOLS') or os.path.join(ROOT, '.tools')
KRYOS = os.environ.get('KRYOS', os.path.join(ROOT, 'kryos', 'bin', 'kryos.exe' if os.name == 'nt' else 'kryos'))
EXE = os.path.join(HERE, 'logicwire.exe' if os.name == 'nt' else 'logicwire')
N = 200_000
random.seed(int(os.environ.get('SEED', '1')))
failures = []

def fail(what):
    failures.append(what)
    if len(failures) <= 20:
        print('FAIL', what)

def build():
    if '--no-copy' not in sys.argv:
        for m in ('mem', 'addr', 'wire', 'exit'):
            shutil.copy(os.path.join(ROOT, 'src', m + '.kry'), os.path.join(HERE, 'src'))
    subprocess.run([KRYOS, 'build', '.', '-o', EXE], cwd=HERE, check=True, capture_output=True)

def run(mode, cases):
    src, dst = os.path.join(HERE, f'{mode}-{os.getpid()}.in'), os.path.join(HERE, f'{mode}-{os.getpid()}.out')
    with open(src, 'w', newline='\n') as f:
        f.writelines(c.hex() + '\n' for c in cases)
    if os.path.exists(dst):
        os.remove(dst)
    t = time.time()
    p = subprocess.run([EXE, mode, src, dst], timeout=300, capture_output=True, text=True)
    if p.returncode:
        fail(f'{mode}: exit code {p.returncode}: {p.stderr[-300:]}')
        return []
    out = open(dst, encoding='utf-8').read().split('\n')[:-1]
    if len(out) != len(cases):
        fail(f'{mode}: {len(out)} answers for {len(cases)} cases')
    print(f'{mode}: {len(cases)} cases, {time.time() - t:.1f} s')
    os.remove(src)
    os.remove(dst)
    return out

def compare(mode, cases, expect):
    got = run(mode, cases)
    bad = 0
    accepted = 0
    for c, g in zip(cases, got):
        e = expect(c)
        accepted += not e.startswith(('0', '-1', 'false'))
        if g != e:
            bad += 1
            if bad <= 3:
                fail(f'{mode}: input {c[:80]!r} got {g!r} want {e!r}')
    if bad:
        fail(f'{mode}: {bad} wrong answers')
    return accepted

# --- addresses -----------------------------------------------------------------

# What the server must refuse, written from the IANA registries, not from addr.kry.
REFUSE4 = [ip.ip_network(n) for n in (
    '0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 '
    '192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 '
    '198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 168.63.129.16/32').split()]
PUBLIC6 = ip.ip_network('2000::/3')
REFUSE6 = [ip.ip_network(n) for n in '2001::/23 2001:db8::/32 2002::/16 2d00::/8 2e00::/7 3000::/4'.split()]
PRIVATE4 = [ip.ip_network(n) for n in '10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16'.split()]
PRIVATE6 = [ip.ip_network(n) for n in 'fc00::/7 fe80::/10'.split()]
# Ranges beyond the refused ones whose edges are worth checking.
MORE = [ip.ip_network(n) for n in (
    '::/128 ::1/128 ::/96 ::ffff:0:0/96 ::ffff:0:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 '
    '100:0:0:1::/64 2001::/32 2001:2::/48 2001:10::/28 2001:20::/28 2001:30::/28 3fff::/20 3ffe::/16 '
    '5f00::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8 2000::/3').split()]

def v6(a):
    return ip.IPv6Address((0xffff << 32) | int(a)) if a.version == 4 else a

def public(a):
    m = a.ipv4_mapped
    if m is not None:
        return not any(m in n for n in REFUSE4)
    return a in PUBLIC6 and not any(a in n for n in REFUSE6)

def answer(a):
    """The runner's line for an address that was read; a is an IPv6Address."""
    m = a.ipv4_mapped
    b = lambda x: 'true' if x else 'false'
    priv = any(m in n for n in PRIVATE4) if m else any(a in n for n in PRIVATE6)
    loop = m.packed[0] == 127 if m else int(a) == 1
    return f'1 {a.packed.hex()} {b(public(a))} {b(priv)} {b(loop)} {b(m is not None)} {m if m else a.compressed}'

def parse(raw):
    """The strict reading we want: bytes in, IPv6Address or None."""
    if not 2 <= len(raw) <= 64 or b'%' in raw:
        return None
    try:
        s = raw.decode('ascii')
        if s.startswith('['):
            return ip.IPv6Address(s[1:-1]) if s.endswith(']') else None
        return v6(ip.ip_address(s))
    except ValueError:
        return None

def borders():
    out = []
    for n in REFUSE4 + REFUSE6 + PRIVATE4 + PRIVATE6 + MORE:
        lo, hi = int(n[0]), int(n[-1])
        top = (1 << n.max_prefixlen) - 1
        for x in (lo - 1, lo, hi, hi + 1):
            if 0 <= x <= top:
                out.append(v6(ip.ip_address(x) if n.version == 4 and x < 2**32 else ip.IPv6Address(x)))
    # IPv4 hidden in IPv6: every refused IPv4 range inside every such form
    for n in REFUSE4:
        for x in (int(n[0]), int(n[-1])):
            for form in (x, (0xffff << 32) | x, (0xffff0000 << 32) | x, (0x0064ff9b << 96) | x,
                         (0x0064ff9b0001 << 80) | x, (0x2002 << 112) | (x << 80) | 1,
                         (0x20010000 << 96) | (x ^ 0xffffffff)):
                out.append(ip.IPv6Address(form))
    return out

def random_address():
    r = random.random()
    if r < 0.3:
        return v6(ip.IPv4Address(random.getrandbits(32)))
    if r < 0.45:
        return ip.IPv6Address(random.getrandbits(128))
    if r < 0.65:
        return ip.IPv6Address((1 << 125) | random.getrandbits(125))
    n = random.choice(REFUSE4 + REFUSE6 + MORE)
    x = int(n[0]) + random.getrandbits(n.max_prefixlen - n.prefixlen)
    return v6(ip.IPv4Address(x)) if n.version == 4 else ip.IPv6Address(x)

def why_differs(a, ours):
    m = a.ipv4_mapped
    x = m if m else a
    table = [('multicast: Python calls it global', x.is_multicast),
             ('Azure platform address 168.63.129.16', str(x) == '168.63.129.16'),
             ('192.88.99/24 old 6to4 relays', x.version == 4 and x in ip.ip_network('192.88.99.0/24')),
             ('192.0.0/24 anycast exceptions', x.version == 4 and x in ip.ip_network('192.0.0.0/24'))]
    if x.version == 6:
        table += [('outside 2000::/3', x not in PUBLIC6),
                  ('2001::/23 protocol assignments', x in ip.ip_network('2001::/23')),
                  ('6to4 2002::/16', x in ip.ip_network('2002::/16')),
                  ('2d00:: up to 3fff:: not handed out', x >= ip.IPv6Address('2d00::') and x in PUBLIC6)]
    for name, hit in table:
        if hit and not ours:
            return name
    return None

def addresses():
    listed = borders()
    values = listed + [random_address() for _ in range(N)]
    cases = [(str(a.ipv4_mapped) if a.ipv4_mapped else a.compressed).encode() for a in values]
    got = run('addr', cases)
    diffs = collections.Counter()
    for a, g in zip(values, got):
        if g != answer(a):
            fail(f'addr {a}: got {g!r} want {answer(a)!r}')
            continue
        ours = g.split()[2] == 'true'
        theirs = (a.ipv4_mapped or a).is_global
        if ours != theirs:
            why = why_differs(a, ours)
            if why is None:
                fail(f'{a}: unexplained difference, ours {ours} ipaddress {theirs}')
            diffs[why] += 1
    print(f'  {len(listed)} borders and hidden-IPv4 forms, {N} random; differences from ipaddress.is_global:')
    for k, v in sorted(diffs.items()):
        print(f'    {v:7d}  {k} (we refuse)')
    registry()

def registry():
    """If the IANA lists are at hand: every entry not marked for public use is refused."""
    n = 0
    for name in ('iana-ipv4-special-registry-1.csv', 'iana-ipv6-special-registry-1.csv'):
        path = os.path.join(TOOLS, 'registries', name)
        if not os.path.exists(path):
            return print('  IANA lists not found, registry check skipped')
        for row in csv.DictReader(open(path, encoding='utf-8')):
            for block in row['Address Block'].split(','):
                net = ip.ip_network(block.split('[')[0].strip())
                if row['Globally Reachable'].startswith('True') or str(net) == '::ffff:0:0/96':
                    continue
                for a in (net[0], net[-1]):
                    n += 1
                    if public(v6(a)):
                        fail(f'registry: {block} ({row["Name"]}) is allowed')
    print(f'  IANA registries: {n} ends of not-public entries refused')

def mutate(b, pool):
    b = bytearray(b)
    for _ in range(random.choice((1, 1, 1, 2, 3, 8))):
        k = random.randrange(6)
        i = random.randrange(len(b) + 1)
        if k == 0 and b:
            b[i % len(b)] = random.choice(pool)
        elif k == 1:
            b.insert(i, random.choice(pool))
        elif k == 2 and b:
            del b[i % len(b)]
        elif k == 3:
            del b[i:]
        elif k == 4:
            b[i:i] = b[max(0, i - 5):i]
        elif b:
            b[i % len(b)] ^= 1 << random.randrange(8)
    return bytes(b)

def noise(limit):
    return random.randbytes(random.randrange(limit))

def address_text_fuzz():
    pool = b'0123456789abcdefABCDEF.:[]%/ x-_\x00\xff'
    fixed = [s.encode() for s in ('', '1', '1.2.3', '1.2.3.4.5', '01.2.3.4', '0x1.2.3.4', '1.2.3.256', '[1.2.3.4]',
             '[::1', '::1]', '[[::1]]', 'fe80::1%eth0', ':::', '1::2::3', '12345::', ' ::1', '::1 ', '::ffff:01.2.3.4',
             '1.2.3.4:80', '[::1]:80', '::1/128', 'x' * 500, '1' * 65)]
    cases = list(fixed)
    while len(cases) < N:
        r = random.random()
        a = random_address()
        t = random.choice((a.compressed, a.exploded, a.compressed.upper(), str(a.ipv4_mapped or a)))
        if random.random() < 0.3:
            t = '[' + t + ']'
        cases.append(mutate(t.encode(), pool) if r < 0.8 else noise(70))
    n = compare('addr', cases, lambda c: answer(parse(c)) if parse(c) is not None else '0')
    print(f'  accepted {n}')

# --- hosts ---------------------------------------------------------------------

SUFFIXES = set(re.search(r'let HOST_SUFFIXES: str = "([^"]*)"',
               open(os.path.join(ROOT, 'src', 'addr.kry'), encoding='utf-8').read()).group(1).split())
LABEL = re.compile(rb'[A-Za-z0-9_-]{1,63}')

def valid_host(b):
    if not 1 <= len(b) <= 253:
        return False
    if parse(b) is not None:
        return True
    if b[:1] in (b'-', b'.'):
        return False
    labels = (b[:-1] if b.endswith(b'.') else b).split(b'.')
    if not all(LABEL.fullmatch(x) for x in labels):
        return False
    return not re.fullmatch(rb'[0-9]+|0[xX][0-9a-fA-F]*', labels[-1])

def site(b):
    a = parse(b)
    if a is not None:
        return str(a.ipv4_mapped or a.compressed)
    p = b.decode().lower().split('.')
    if p[-1] == '':
        p.pop()
    keep = 2
    for k in (4, 3, 2):
        if len(p) >= k and '.'.join(p[-k:]) in SUFFIXES:
            keep = k + 1
            break
    return '.'.join(p[-keep:])

def host_line(b):
    return f'true {site(b).encode().hex()}' if valid_host(b) else 'false -'

def hosts():
    fixed = {'mail.example.co.uk': 'example.co.uk', 'A.B.Example.COM.': 'example.com', 'x.y.github.io': 'y.github.io',
             'github.io': 'github.io', 'co.uk': 'co.uk', 'localhost': 'localhost', 'a.b.com.br': 'b.com.br',
             'www.example.co.jp': 'example.co.jp', 'www.example.com.au': 'example.com.au', 'my.bucket.s3.amazonaws.com':
             'bucket.s3.amazonaws.com', '10.1.2.3': '10.1.2.3', '[2001:DB8::0:1]': '2001:db8::1'}
    for h, want in fixed.items():
        if site(h.encode()) != want:
            fail(f'reference: {h} -> {site(h.encode())}, want {want}')
    bad = ['', '.', '..', 'a..b', '.a.com', '-a.com', 'a b.com', 'a.com/x', 'a.com:80', 'user@a.com', '127.1', '1.2.3',
           '2130706433', '0x7f000001', '0x7f.0.0.0x1', '017700000001', '1.2.3.4.', 'a' * 64 + '.com', ('a.' * 127) + 'a',
           'b\u00fccher.de', 'a\x00.com', 'a.com\n']
    for h in bad:
        if valid_host(h.encode()):
            fail(f'reference: {h!r} counted as a host')
    pool = b'abcXYZ0123456789.-_.: /%\x00\x80\xff[]'
    words = 'a b www mail example co com uk br au jp org net io github blob core windows s3 amazonaws 127 0x7f 1'.split()
    cases = [h.encode() for h in list(fixed) + bad]
    for s in SUFFIXES:
        cases += [s.encode(), ('x.' + s).encode(), ('y.x.' + s.upper()).encode()]
    while len(cases) < N:
        r = random.random()
        h = '.'.join(random.choice(words) for _ in range(random.randrange(1, 6))).encode()
        cases.append(h if r < 0.3 else mutate(h, pool) if r < 0.75 else noise(300) if r < 0.85 else (b'a' * random.randrange(60, 70) + b'.') * random.randrange(1, 5))
    # both sides read a line as bytes; the runner never prints the input back
    n = compare('host', cases, host_line)
    print(f'  accepted {n}, {len(SUFFIXES)} endings')
    psl()

# Names that have one owner per name although the list does not say so.
OWN = {'glitch.me', 'wordpress.com', 'weebly.com', 'neocities.org', 'replit.dev'}

def psl():
    path = os.path.join(TOOLS, 'registries', 'psl.dat')
    if not os.path.exists(path):
        return print('  Public Suffix List not found, check skipped')
    rules = {l.strip() for l in open(path, encoding='utf-8') if l.strip() and not l.startswith('//')}
    missing = [s for s in SUFFIXES - OWN if s not in rules and '*.' + s.split('.', 1)[1] not in rules]
    if missing:
        fail(f'endings not in the Public Suffix List: {sorted(missing)}')
    print(f'  {len(SUFFIXES - OWN) - len(missing)} endings are in the Public Suffix List, {len(OWN)} added by hand')

# --- wire ----------------------------------------------------------------------

def pad(c):
    return c + bytes(max(0, 600 - len(c)))

def request_line(c):
    b = pad(c)
    kind, fam, n = b[0], b[17], b[18]
    more = n + 2 if 1 <= kind <= 4 and fam in (0, 4, 6) and n <= 253 and (kind == 4 or (kind == 1) == (n > 0)) else -1
    no = f'{more} 0 0 - 0'
    if more < 0:
        return no
    host, port = b[19:19 + n], int.from_bytes(b[19 + n:21 + n], 'big')
    if kind == 1 and not (port and all(32 < x < 127 for x in host) and valid_host(host)):
        return no
    if kind == 4 and n and parse(host) is None:
        return f'{more} 0 0 - 0'
    return f'{more} {kind} {fam} {host.hex() if kind in (1, 4) and n else "-"} {port}'

def welcome_line(c):
    b = pad(c)
    flags, bits = b[1], b[18]
    if b[0] or flags > 7 or bits > 128 or (flags & 2 and not 32 <= bits <= 120):
        return '-1 0'
    return f'{flags} {bits}'

def other_line(c):
    b = pad(c)
    status = b[0] if b[0] <= 7 else -1
    return f'{status} {int.from_bytes(b[0:2], "big")} {int.from_bytes(b[18:20], "big")} {b[0]} true'

def good_request():
    kind = random.choice((1, 1, 1, 2, 3, 4, 4))
    host = random.choice((b'example.com', b'10.0.0.1', b'::1', b'a' * 63 + b'.io', b'127.1', b'bad host', b'x.y.z')) if kind == 1 else random.choice((b'', b'1.1.1.1', b'9.9.9.9', b'2606:4700:4700::1111', b'dns.example.com', b'1.1.1', b'1.1.1.1 ')) if kind == 4 else b''
    port = random.choice((0, 1, 443, 65535))
    return bytes([kind]) + random.randbytes(16) + bytes([random.choice((0, 4, 6)), len(host)]) + host + port.to_bytes(2, 'big')

def good_welcome():
    return bytes([0, random.randrange(8)]) + random.randbytes(16) + bytes([random.choice((0, 31, 32, 64, 120, 121, 128, 129))]) + random.randbytes(16)

def wire():
    pool = bytes(range(256))
    for mode, make, line in (('request', good_request, request_line), ('welcome', good_welcome, welcome_line),
                             ('other', lambda: bytes([random.randrange(10)]) + random.randbytes(40), other_line)):
        cases = []
        while len(cases) < N:
            r = random.random()
            cases.append(make() if r < 0.3 else mutate(make(), pool) if r < 0.8 else noise(600))
        n = compare(mode, cases, line)
        print(f'  accepted {n}')

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=')

def code_of(pin, token, host, port, version=1, hlen=None, extra=b''):
    raw = bytes([version]) + pin + token + port.to_bytes(2, 'big') + bytes([len(host) if hlen is None else hlen]) + host + extra
    return b'knet1.' + b64(raw + hashlib.sha256(raw).digest()[:4])

def pair_line(c):
    s = c.lstrip(b' \t\r\n').rstrip(b' \t\r\n.')
    if len(c) > 4096 or len(c) < 6 or not 6 <= len(s) <= 440 or not s.startswith(b'knet1.'):
        return '0'
    body = s[6:]
    if not re.fullmatch(rb'[A-Za-z0-9_-]*', body) or len(body) % 4 == 1:
        return '0'
    raw = base64.urlsafe_b64decode(body + b'=' * (-len(body) % 4))
    if b64(raw) != body or len(raw) < 73 or raw[0] != 1:
        return '0'
    h = raw[67]
    host, port = raw[68:68 + h], int.from_bytes(raw[65:67], 'big')
    if (len(raw) != 72 + h or raw[-4:] != hashlib.sha256(raw[:-4]).digest()[:4] or not port
            or not all(32 < x < 127 for x in host) or not valid_host(host)):
        return '0'
    return f'1 {host.hex()} {port} {raw[1:65].hex()} {s.hex()}'

def pairs():
    hosts_ = [b'example.org', b'10.1.2.3', b'2001:db8::1', b'[::1]', b'a' * 63 + b'.' + b'b' * 63 + b'.' + b'c' * 63 + b'.' + b'd' * 61,
              b'x', b'bad host', b'127.1', b'', b'a' * 254, b'caf\xc3\xa9.com', b'a\x00b']
    pool = b'ABCabc012-_.= \n\r\t+/:\x00\xff'
    def good():
        return code_of(random.randbytes(32), random.randbytes(32), random.choice(hosts_[:6]), random.randrange(1, 65536))
    cases = [b'', b'knet1.', b'knet1', b' ' * 5000 + good(), good() + b'.', b'  ' + good() + b'.\r\n', good() + b'=', good().upper()]
    while len(cases) < N:
        r = random.random()
        if r < 0.1:
            cases.append(random.choice((b' ', b'\n', b'')) + good() + random.choice((b'.', b' \r\n', b'')))
        elif r < 0.55:
            cases.append(mutate(good(), pool))
        elif r < 0.8:
            # right check bytes, odd insides
            host = random.choice(hosts_)
            cases.append(code_of(random.randbytes(32), random.randbytes(32), host, random.choice((0, 1, 65535)),
                                 version=random.choice((1, 1, 1, 0, 2)),
                                 hlen=random.choice((None, None, None, 0, 1, 255, max(0, len(host) - 1) % 256)),
                                 extra=random.choice((b'', b'', b'', b'x', bytes(300)))))
        elif r < 0.9:
            cases.append(b'knet1.' + b64(noise(360)))
        else:
            cases.append(noise(500))
    n = compare('pair', cases, pair_line)
    print(f'  accepted {n}')

def unit():
    p = subprocess.run([EXE], timeout=60, capture_output=True, text=True)
    print(p.stdout.strip())
    if p.returncode or 'misc: 0 failures' not in p.stdout or 'exit: 0 failures' not in p.stdout:
        fail(f'built-in checks, exit code {p.returncode} {p.stderr[-300:]}')

def peak_memory(n):
    """Peak memory in MB of the runner doing n rounds of everything that makes text."""
    p = subprocess.Popen([EXE, 'churn', str(n)])
    if os.name == 'nt':
        import ctypes, ctypes.wintypes as w
        p.wait(timeout=60)
        class Counters(ctypes.Structure):
            _fields_ = [('cb', w.DWORD), ('faults', w.DWORD)] + [(x, ctypes.c_size_t) for x in 'peak a b c d e f g'.split()]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        ctypes.windll.psapi.GetProcessMemoryInfo(w.HANDLE(int(p._handle)), ctypes.byref(c), c.cb)
        peak, code = c.peak / 2**20, p.returncode
    else:
        _, status, used = os.wait4(p.pid, 0)
        peak, code = used.ru_maxrss / 1024, status
    if code:
        fail(f'churn: exit code {code}')
    return peak

def memory():
    a, b = peak_memory(10_000), peak_memory(100_000)
    print(f'memory: peak {a:.1f} MB after 10000 rounds, {b:.1f} MB after 100000')
    if not a or b - a > 3:
        fail('memory grows with use')

PARTS = {f.__name__: f for f in (unit, addresses, address_text_fuzz, hosts, wire, pairs, memory)}

if '--part' in sys.argv:
    PARTS[sys.argv[sys.argv.index('--part') + 1]]()
    sys.exit(bool(failures))

# build once, then every part in its own process at the same time
build()
start = time.time()
running = [(name, subprocess.Popen([sys.executable, os.path.abspath(__file__), '--part', name],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)) for name in PARTS]
bad = []
for name, p in running:
    out = p.communicate(timeout=240)[0]
    print(f'--- {name}\n{out.strip()}')
    if p.returncode:
        bad.append(name)
print(f'{time.time() - start:.0f} s')
print('FAILED:', ', '.join(bad)) if bad else print('all passed')
sys.exit(bool(bad))
