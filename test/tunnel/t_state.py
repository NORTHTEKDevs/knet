# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The process `knet tunnel` by itself: its states, its port, who may in, another network, sleep,
its end, and what it costs when nothing happens. No connection goes through the tunnel here."""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tun import *
from testsite import TcpSite


def state_line(t, start, limit):
    """Waits for a state line that begins so; how long after the start it came."""
    line = t.wait('state ' + start, limit)
    return next(at for at, l in t.lines if l == line)


def up_and_down():
    """The server answers, is silent, answers again, is started again, is told that we leave."""
    with Vpnd.wg() as v:
        t = Tunnel(v.conf())
        try:
            up = t.state(2, 8)
            words = [l for _, l in t.lines]
            assert words[1:4] == ['state 1', 'net 10.42.0.2 - 10.42.0.1', 'state 2'], words
            s, status = t.inner(3)
            assert status == 0 and s.recv(99) == ip16('10.42.0.2') + bytes(16), 'what the tunnel has'
            time.sleep(1)
            v.trouble(silent=True)
            waits = t.inner(1, '5.77.1.5', 80, limit=16, wait=False)[0]
            a = t.state(3, 15.5)
            assert t.says() == 'state 3 The server does not answer.', t.says()
            waits.settimeout(0.5)
            assert waits.recv(9) == b'\x08', 'who waits for a connection is told that there is no way'
            assert t.inner(1, '5.77.1.5', 80, limit=0.5)[1] == 8, 'and the next one at once'
            time.sleep(4)
            v.calm()
            b = t.state(2, 8)
            t.end()
            assert t.p.returncode == 0, t.p.returncode
        finally:
            t.p.kill()
    print(f'ok up after {up:.2f} s; the server silent: state 3 after {a:.1f} s; back: up after {b:.1f} s; told to stop: exit code 0')


def nobody():
    """Servers that never were there."""
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(('127.0.0.1', 0))
    a = Tunnel(wg_text(silent.getsockname()[1]))
    b = Tunnel(wg_text(free_udp()))
    try:
        assert a.says() == 'state 1'
        s = time.time()
        assert a.inner(1, '10.9.9.9', 80)[1] == 8 and a.inner(2)[1] == 8 and a.inner(3)[1] == 8
        assert time.time() - s < 1, 'without a tunnel it is said at once'
        at = state_line(a, '3 The server does not answer.', 14)
        assert 9.5 < at - a.lines[0][0] < 11, a.lines
        state_line(b, '3 The server refuses the connection.', 14)
        assert silent.recvfrom(999)[1]
    finally:
        a.end()
        b.end()
    print('ok nobody at the server: state 1, after ten seconds 3 with a sentence, status 8 at once')


def broken():
    """Files that cannot be used, and no file."""
    good = wg_text(5)
    for kind, text, says in [
            (1, 'hello', ''), (1, good.replace('PrivateKey', 'Something'), ''), (1, good.replace('= 127.0.0.1:5', '= 127.0.0.1:0'), ''),
            (7, good, 'The tunnel was started without a server.'), (1, '', 'The tunnel was started without a server.')]:
        t = Tunnel(text, kind, wait=False)
        line = t.wait('state 4 ' + says, 10)
        assert len(line) > 20 and line.endswith('.'), line
        assert t.p.wait(5) == 2, t.p.returncode
        t.end()
    p = subprocess.run([str(KNET), 'tunnel', '--parent', str(os.getpid())], input=os.urandom(20), capture_output=True, creationflags=HIDDEN, timeout=10)
    assert p.returncode == 2 and p.stdout.startswith(b'state 4 The tunnel was started without a server.'), p
    print('ok a file that cannot be used: state 4, a sentence, exit code 2')


def port_again():
    """The port of the last tunnel again, also when connections were open as it ended."""
    with Vpnd.wg() as p:
        first = Tunnel(p.conf())
        port, open_ones = first.port, []
        for i in range(20):
            open_ones.append(first.inner(1, '10.9.9.9', 80, wait=False)[0])
        for i in range(5):
            first.end()
            first = Tunnel(p.conf(), args=['--port', port])
            assert first.port == port, first.port
            open_ones.append(first.inner(1, '10.9.9.9', 80, wait=False)[0])
        other = Tunnel(p.conf(), args=['--port', port])
        assert other.port != port and 20000 <= other.port < 45000, other.port
        # nobody else can listen there and be shown the secret
        for option in (None, socket.SO_REUSEADDR):
            for address in ('127.0.0.1', '0.0.0.0'):
                with socket.socket() as thief:
                    if option:
                        thief.setsockopt(socket.SOL_SOCKET, option, 1)
                    try:
                        thief.bind((address, port))
                        thief.listen()
                    except OSError:
                        continue
                    # beside it on all addresses: still not where the connections go
                    s, status = first.inner(3)
                    assert address == '0.0.0.0' and status in (0, 8), f'bound a second time: {address} {option}'
        first.end()
        other.end()
    print('ok the same port again five times, another one when it is taken, and nobody else can have it meanwhile')


def strangers():
    """Who does not show the secret gets nothing, and does not keep the others out."""
    with Vpnd.wg() as p:
        t = Tunnel(p.conf())
        try:
            t.state(2, 8)
            before = t.usage()
            for bad in (os.urandom(32), t.secret[:31] + bytes([t.secret[31] ^ 1]), bytes(32)):
                assert t.inner(3, secret=bad)[1] is None
            assert t.inner(9)[1] is None, 'an unknown kind'
            # half of the head, then nothing
            half = socket.create_connection(('127.0.0.1', t.port))
            half.sendall(t.secret + b'\1')
            a = time.time()
            half.settimeout(8)
            try:
                assert half.recv(1) == b''
            except ConnectionError:
                pass
            half_after = time.time() - a
            # three seconds, and more when the PC is busy with other tests
            assert 2.8 < half_after < 7, half_after
            # byte by byte is fine
            slow = socket.create_connection(('127.0.0.1', t.port))
            slow.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for b in t.secret + bytes([3]) + bytes(20):
                slow.sendall(bytes([b]))
                time.sleep(0.005)
            slow.settimeout(3)
            assert slow.recv(1) == b'\0'
            # hundreds that say nothing, and in between somebody who may
            many, longest = [], 0
            for i in range(700):
                many.append(socket.create_connection(('127.0.0.1', t.port)))
                if i % 30 == 29:
                    a = time.time()
                    assert t.inner(3)[1] == 0
                    longest = max(longest, time.time() - a)
            assert t.usage()[1] < before[1] + 530, (before, t.usage())
            time.sleep(4)
            after = t.usage()
            assert after[1] <= before[1] + 2, (before, after)
            assert longest < 0.5, longest
            [s.close() for s in many]
            assert t.says() == 'state 2'
            t.end()
        finally:
            t.p.kill()
    print(f'ok strangers get nothing; half a head is given up after {half_after:.1f} s; with 700 silent ones the right one waits {longest * 1000:.0f} ms; '
          f'handles {before[1]} then {after[1]}')


def moved():
    """The address of the real adapter: another one, none, back, and the same again."""
    here = OUT / 'work' / f'from-{os.getpid()}'
    here.parent.mkdir(parents=True, exist_ok=True)
    here.write_text('127.0.0.1')

    def put(text):
        here.with_suffix('.new').write_text(text)
        while True:
            try:
                return os.replace(here.with_suffix('.new'), here)
            except PermissionError:
                time.sleep(0.01)
    with Vpnd.wg() as p:
        def seen():
            return p.facts()['clients'][0]['from']
        t = Tunnel(p.conf(), args=['--from', here])
        try:
            t.state(2, 8)
            first = seen()
            assert first.startswith('udp:127.0.0.1:'), first
            time.sleep(1.5)
            # harmless: the same address
            put('127.0.0.1\n')
            time.sleep(1.5)
            assert seen() == first, 'nothing has changed and yet it began again'
            put('127.0.0.7')
            a = time.time()
            while not seen().startswith('udp:127.0.0.7:'):
                assert time.time() - a < 2, seen()
                time.sleep(0.01)
            a = time.time() - a
            time.sleep(4)
            assert t.says() == 'state 2', t.lines
            put('')
            t.wait('state 1 This PC has no network at the moment.', 17)
            state_line(t, '3 This PC has no network at the moment.', 17)
            put('127.0.0.8')
            b = t.state(2, 8)
            assert seen().startswith('udp:127.0.0.8:'), seen()
            t.end()
        finally:
            t.p.kill()
            here.unlink(missing_ok=True)
    print(f'ok another address: in use after {a * 1000:.0f} ms and never down; none: a sentence; back: up after {b:.1f} s')


def slept():
    """The PC sleeps, here the processes alone: one that has nothing to do and three in the middle
    of a download. The server has forgotten them when they wake up."""
    with Vpnd.wg(clients=4) as v, TcpSite('127.77.1.5') as site:
        v.map('5.77.1.5', '127.77.1.5')
        ts = [Tunnel(v.conf(i)) for i in (1, 2, 3, 4)]
        try:
            for t in ts:
                t.state(2, 8)
            for t in ts[1:]:
                s = t.inner(1, '5.77.1.5', site.port)[0]
                s.sendall(b'GET 4000000000\n')
                threading.Thread(target=swallow, args=(s,), daemon=True).start()
            time.sleep(1)
            at = len(ts[0].lines)
            for t in ts:
                suspend(t.pid, True)
            v.forget()
            time.sleep(20)
            for t in ts:
                suspend(t.pid, False)
            a, took = time.time(), []
            for t in ts:
                assert t.inner(1, '5.77.1.5', site.port, limit=20)[1] == 0
                took.append(time.time() - a)
            # new keys can be there within milliseconds, and the word for it comes up to 100 ms later
            ts[0].state(2, 2)
            assert [l for _, l in ts[0].lines[at:] if l[0] == 's'] == ['state 1', 'state 2'], ts[0].lines
            assert max(took) < 6, took
            for t in ts:
                t.end()
        finally:
            for t in ts:
                t.p.kill()
    print(f'ok four that slept for 20 s, three in the middle of a download, and the server forgot them: a new connection after {", ".join(f"{x:.2f}" for x in took)} s')


def swallow(s):
    try:
        while s.recv(1 << 18):
            pass
    except OSError:
        pass


def parent():
    """The program that started it is ended hard."""
    with Vpnd.wg() as p:
        boss = subprocess.Popen([sys.executable, '-I', '-c', 'input()'], stdin=subprocess.PIPE, creationflags=HIDDEN)
        t = Tunnel(p.conf(), parent=boss.pid)
        try:
            t.state(2, 8)
            boss.kill()
            took = gone(t.pid, 3)
        finally:
            boss.kill()
            t.p.kill()
    print(f'ok the program was ended hard: the tunnel follows ({took * 1000:.0f} ms)')


def names():
    """The server has a name, which is looked up after the process has given up its rights."""
    with Vpnd.wg() as p, Names({'vpn.test': '127.0.0.1'}) as n:
        t = Tunnel(p.conf().replace('127.0.0.1:', 'vpn.test:'), args=['--names', n.port])
        u = Tunnel(p.conf().replace('127.0.0.1:', 'nowhere.test:'), args=['--names', n.port])
        # nobody answers there, and Windows knows this one by itself
        w = Tunnel(p.conf().replace('127.0.0.1:', 'localhost:'), args=['--names', free_udp()])
        try:
            a = t.state(2, 8)
            state_line(u, '1 The address of the server could not be looked up.', 8)
            state_line(u, '3 The address of the server could not be looked up.', 14)
            assert n.asked['vpn.test'] and n.asked['nowhere.test'], n.asked
            b = state_line(w, '2', 14)
            for x in (t, u, w):
                x.end()
        finally:
            for x in (t, u, w):
                x.p.kill()
    print(f'ok names after the hardening: up {a:.2f} s after the port, by Windows itself after {b:.1f} s; an unknown one: a sentence')


def rights_left():
    with Vpnd.wg() as p:
        t = Tunnel(p.conf())
        try:
            t.state(2, 8)
            assert rights(t.pid) == (0, 0x1000, True), rights(t.pid)
            assert not [l for _, l in t.lines if 'Could not' in l], t.lines
            assert full_speed(t.pid)
            t.end()
        finally:
            t.p.kill()
    print('ok no privileges, low integrity, no child processes; not slowed down on battery')


def quiet():
    """What it costs when nothing happens."""
    with Vpnd.wg() as p:
        t = Tunnel(p.conf())
        try:
            t.state(2, 8)
            time.sleep(3)
            a, c = t.usage(), cycles(t.pid)
            time.sleep(20)
            b, d = t.usage(), cycles(t.pid)
            assert t.says() == 'state 2', t.lines
            assert b[2] - a[2] < 0.1, (a, b)
            assert b[0] < a[0] + 500 and b[1] <= a[1] + 1, (a, b)
            t.end()
        finally:
            t.p.kill()
    print(f'ok idle for 20 s: {(d - c) / 1e6:.0f} million cycles, {b[0]} KB of its own, {b[1]} handles')


if __name__ == '__main__':
    run_parts('state', [up_and_down, nobody, broken, port_again, strangers, moved, slept, parent, names, rights_left, quiet])
