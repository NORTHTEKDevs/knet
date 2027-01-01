# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""way.kry: start, stop, how it is, with a stand-in for the process."""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tun import *

STAND = f'"{sys.executable}" "{HERE / "stand_in.py"}"'
UP = 'port\nnet 10.9.0.2 - 10.9.0.1\nfar 31\nstate 2\n'


def basics():
    w = Way(STAND, 'basics')
    n = w.dir / 'notes'
    assert w.state() == (0, '') and w('words') == '' and w('feed') == '' and w('net') == 'no' and w('far') == '-1'
    assert w.start(f'note {n}\nwait 0.2\n' + UP, kind=1, user='anna', password='p\xe4ss') == ''
    assert w.state()[0] == 1 and w('net') == 'no'
    w.until(2, 5)
    assert w('net') == '10.9.0.2 ::' and w('far') == '31', (w('net'), w('far'))
    words, feed = w('words'), bytes.fromhex(w('feed'))
    me = notes(n)[0]
    assert len(feed) == 34 and words == f'tunnel-{int.from_bytes(feed[32:], "big")}', words
    assert me['secret'] == hashlib.sha256(feed[:32]).hexdigest() and len(set(feed[:32])) > 10
    assert (me['kind'], me['names'], me['zero'], me['user'], me['password']) == (1, 0, '0000', 'anna', 'p\xe4ss'), me
    assert me['arg'] == {'--parent': str(w.p.pid)}, me['arg']
    print('ok started: file, login, parent; its state, addresses and distance arrive')
    # does it lead anywhere: counts while it is up, and only for this tunnel
    assert w('reach') == '0'
    assert w.start(UP + 'reach 1\nwait 0.6\nreach 0\nwait 0.6\nstate 1\nwait 0.6\nstate 2\nwait 0.6\nreach 1\nstate 3 gone\nwait 0.6\nstate 2\n') == ''
    seen, t = [], time.time()
    while time.time() - t < 4.2:
        now = w('state').split()[0] + ' ' + w('reach')
        if not seen or now != seen[-1]:
            seen.append(now)
        time.sleep(0.01)
    assert [x for x in seen if x not in ('2 0', '1 0')] == ['2 1', '2 -1', '3 0'], seen
    assert w.state()[0] == 2 and w('reach') == '0', 'a new start of the state forgets it'
    print('ok whether anything gets through: told while it is up, forgotten with every other state')
    # another one: the first is over before it begins, port and secret stay
    m = w.dir / 'notes2'
    assert w.start(f'note {m}\n' + UP) == ''
    w.until(2, 5)
    assert not alive(me['pid']) and notes(n)[-1]['ended'] <= notes(m)[0]['began']
    assert w('words') == words and bytes.fromhex(w('feed')) == feed and notes(m)[0]['arg']['--port'] == words[7:]
    assert w.start(f'note {m}\n' + UP, names=1) == '' and w.until(2, 5) and w('words') == 'tls-' + words[7:]
    print('ok another server: the old process ends first, port and secret stay, names over TLS change the words')
    t = time.time()
    w('stop')
    assert time.time() - t < 1 and w.state() == (0, '') and w('words') == '' and w('feed') == ''
    assert not any(alive(x['pid']) for x in notes(m))
    print('ok stopped: the process is gone')
    assert w.start('x' * 60001) == 'The file for this server is too long.' and w.start('') == 'There is no file for this server.'
    # whatever is on its standard output
    assert w.start(UP + 'raw ' + b'state 9 x\nport 70000\nport x\nnet\nnet 1 2\nfar -1\nfar 99999999999\nstate\n\n\n'.hex()
                   + '\nraw ' + (b'\xff\xfe\x80' * 3000 + b'\nstate 3 a\xc3\x28b\r\n').hex()) == ''
    w.until(3, 5)
    assert w.state() == (3, 'a?(b'), w.state()
    assert w('words') == words and w('far') == '-1' and w('net') == 'no'
    print('ok nonsense on its standard output changes nothing')
    w.end()


def ends():
    w = Way(STAND, 'ends')
    n = w.dir / 'notes'
    # crashes: again after 0.5, 1 and 2 seconds, then no more
    t = time.time()
    assert w.start(f'note {n}\n{UP}wait 0.2\nexit 3\n') == ''
    seen = []
    while not seen or seen[-1][0] != 4:
        s = w.state()
        if not seen or seen[-1] != s:
            seen.append(s)
        assert time.time() - t < 15, seen
        time.sleep(0.01)
    took = time.time() - t
    began = [x['began'] for x in notes(n) if 'began' in x]
    gaps = [b - a for a, b in zip(began, began[1:])]
    assert len(began) == 4 and gaps[0] > 0.6 and gaps[1] > 1.1 and gaps[2] > 2.1, gaps
    states = [s[0] for i, s in enumerate(seen) if i == 0 or seen[i - 1][0] != s[0]]
    assert states == [1, 2] * 4 + [4], seen
    assert seen[-1][1] == 'The tunnel ended by itself again and again.'
    time.sleep(1)
    assert len([x for x in notes(n) if 'began' in x]) == 4 and w('words')
    print(f'ok ended by itself: started again three times, then a sentence ({took:.1f} s)')
    # failed for good: not again
    assert w.start(f'note {w.dir / "n2"}\nport\nstate 4 The server refused the user name or the password.\nexit 2\n') == ''
    w.until(4, 5)
    time.sleep(1.5)
    assert w.state() == (4, 'The server refused the user name or the password.')
    assert len([x for x in notes(w.dir / 'n2') if 'began' in x]) == 1
    print('ok failed for good: its sentence, and no more tries')
    # does not listen when told to go
    assert w.start(f'note {w.dir / "n3"}\ndeaf\n{UP}') == ''
    w.until(2, 5)
    pid = notes(w.dir / 'n3')[0]['pid']
    t = time.time()
    w('stop')
    took = time.time() - t
    assert not alive(pid) and 1.9 < took < 4, took
    print(f'ok one that does not go is ended ({took:.1f} s)')
    # stopping while it waits to begin again
    assert w.start(f'note {w.dir / "n4"}\nport\nexit 3\n') == ''
    while w.state()[1] == '':
        time.sleep(0.01)
    w('stop')
    time.sleep(1)
    assert w.state() == (0, '') and len([x for x in notes(w.dir / 'n4') if 'began' in x]) == 1
    print('ok stopped between two tries: it stays stopped')
    # the program is ended hard
    assert w.start(f'note {w.dir / "n5"}\n{UP}') == ''
    w.until(2, 5)
    pid = notes(w.dir / 'n5')[0]['pid']
    w.p.kill()
    print(f'ok the program was ended hard: the process follows ({gone(pid, 3) * 1000:.0f} ms)')
    w = Way('C:/not/there.exe', 'missing')
    assert w.start(UP) == 'The tunnel could not be started.' and w.state() == (0, '')
    w.end()
    print('ok no program to start: a sentence')


def silent():
    w = Way(STAND, 'silent')
    n = w.dir / 'notes'
    assert w.start(f'note {n}\n') == ''
    t = time.time()
    while len([x for x in notes(n) if 'began' in x]) < 2:
        assert w.state()[0] == 1 and time.time() - t < 25
        time.sleep(0.1)
    took = time.time() - t
    assert took > 14 and not alive(notes(n)[0]['pid'])
    print(f'ok not a word: ended and started again after {took:.0f} s')
    w.end()


def many():
    w = Way(STAND, 'many')
    assert w.start(UP) == ''
    w.until(2, 5)
    w('stop')
    first = handles(w.p.pid)
    for i in range(3):
        assert w('busy') == 'busy'
        t = time.time()
        while time.time() - t < 3:
            assert w.start(UP) == ''
            w.until(2, 5)
            w('stop')
    time.sleep(0.5)
    assert w.start(UP) == ''
    w.until(2, 5)
    w('stop')
    last = handles(w.p.pid)
    assert last <= first + 12, (first, last)
    w.end()
    print(f'ok started and stopped {w.files} times while four threads asked: {first} handles before, {last} after')


def inner():
    import socket, struct
    w = Way(STAND, 'inner')
    assert w('set') == '0' and w('tcp', '127.0.0.1', 80, 1000).startswith('-8 0') and w('udp').startswith('-8')
    l = socket.create_server(('127.0.0.1', 0))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.0.0.1', 0))
    u.settimeout(5)
    assert w.start(UP.replace('10.9.0.1', '127.0.0.1')) == ''
    w.until(2, 5)
    assert w('set') == '34' and w('innernet') == '10.9.0.2 ::'
    fd = int(w('tcp', '127.0.0.1', l.getsockname()[1], 3000).split()[0])
    assert fd > 0
    c, _ = l.accept()
    assert w('send', fd, 'hello') == '5' and c.recv(100) == b'hello'
    c.sendall(b'back')
    assert w('recv', fd, 2000) == '4 ' + b'back'.hex()
    assert w('recv', fd, 100) == '-2 '
    assert w('finish', fd) and c.recv(100) == b''
    c.sendall(b'later')
    assert w('recv', fd, 2000) == '5 ' + b'later'.hex()
    c.close()
    assert w('recv', fd, 2000) == '0 '
    w('close', fd)
    l.close()
    r = w('tcp', '127.0.0.1', 9, 5000).split()
    assert r[0] == '-1', r
    r = w('tcp', '192.0.2.1', 9, 700).split()
    assert r[0] == '-2' and 650 < int(r[1]) < 1500, r
    print('ok TCP: both ways, half-close, refused, too slow')
    fd = int(w('udp').split()[0])
    assert fd > 0 and w('usend', fd, '127.0.0.1', u.getsockname()[1], 'question') == '8'
    d, a = u.recvfrom(100)
    assert d == b'question'
    u.sendto(b'x' * 3000, a)
    u.sendto(b'', a)
    u.sendto(b'cut here', a)
    me = f'127.0.0.1 {u.getsockname()[1]}'
    assert w('urecv', fd, 2000, 5000) == f'3000 {me} ' + '78' * 3000
    assert w('urecv', fd, 2000, 5000) == f'0 {me} '
    assert w('urecv', fd, 2000, 3) == f'3 {me} ' + b'cut'.hex()
    assert w('urecv', fd, 100, 5000) == '-2 '
    # the tunnel's name server number 1
    assert w('usend', fd, '::1', u.getsockname()[1], 'name') == '4' and u.recvfrom(100)[0] == b'name'
    w('stop')
    assert w('urecv', fd, 2000, 5000) == '-1 ' and w('usend', fd, '127.0.0.1', 9, 'x') in ('-1', '1')
    r = w('tcp', '127.0.0.1', 9, 5000).split()
    assert r[0] == '-8' and int(r[1]) < 2000, r
    w.end()
    print('ok UDP: both ways, empty, too long for the room, by the number of the name server; the tunnel gone ends it')


if __name__ == '__main__':
    run_parts('way', [basics, ends, silent, many, inner])
