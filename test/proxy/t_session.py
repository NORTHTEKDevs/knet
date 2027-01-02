# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The proxy serves the programs of the Windows sign-in it runs in, and Windows' own services.
A program of somebody else who is signed in to the PC at the same time is turned away.
This test is such a program once knet is told that it runs in another sign-in (slot 286)."""
import ctypes
from lib import *

sp = free_port()
server = reference(sp)
k = Knet().setup(sp, lan=0)
site = Site('127.77.0.10')
k.cmd('exit', 'site', 10, '::ffff:127.77.0.0', 112)

# The rule. mine: knet's sign-in. theirs: the caller's; 0 outside any sign-in, where Windows' services
# run and the programs of people signed in from afar (SSH); -1 Windows could not be asked, -2 the
# program is gone or not in Windows' list. started: when the program with that id started; made: when
# the socket was made; now: the time (all as Windows counts, 10,000,000 a second; 0 not known).
# known, for a caller outside any sign-in: 1 it is a service of Windows or runs under knet's own
# account, 0 neither.
# The answer: 0 served, 1 turned away as somebody else's, 2 as nobody's, 3 as a stranger outside any
# sign-in.
S = 10_000_000
SAYS = ('served', 'turned away as somebody else', 'turned away as nobody', 'turned away as a stranger outside any sign-in')
for mine, theirs, started, made, now, known, why, what in (
        (1, 1, 100 * S, 200 * S, 201 * S, 0, 0, 'a program of the same sign-in'),
        (1, 0, 100 * S, 200 * S, 201 * S, 1, 0, "one of Windows' services, or a program of knet's own account outside any sign-in"),
        (1, 0, 100 * S, 200 * S, 201 * S, 0, 3, 'a program outside any sign-in that is neither, as of somebody signed in over SSH'),
        (2, 0, 100 * S, 200 * S, 201 * S, 0, 3, 'the same seen from the second sign-in'),
        (1, 2, 100 * S, 200 * S, 201 * S, 1, 1, 'a program of another sign-in'),
        (3, 1, 100 * S, 200 * S, 201 * S, 1, 1, 'a program of the first sign-in, seen from the third'),
        (1, -1, 0, 0, 201 * S, 1, 2, 'a caller about whom Windows could not be asked'),
        (1, -2, 0, 0, 201 * S, 1, 2, 'a program that is gone or not in the list'),
        (0, 0, 100 * S, 200 * S, 201 * S, 0, 3, 'a stranger outside any sign-in, also when knet itself runs there'),
        (0, 0, 100 * S, 200 * S, 201 * S, 1, 0, 'a service or a program of its own account, when knet itself runs outside any sign-in'),
        (0, 1, 100 * S, 200 * S, 201 * S, 1, 1, 'a program of a sign-in at the screen, seen from a knet outside any'),
        (-1, 2, 100 * S, 200 * S, 201 * S, 1, 2, 'anybody, when knet does not know its own sign-in'),
        (-1, 0, 100 * S, 200 * S, 201 * S, 1, 2, 'a service too, then'),
        (1, 1, 300 * S, 200 * S, 400 * S, 1, 2, 'a program that started after the socket was made (its id belonged to another before)'),
        (1, 0, 300 * S, 200 * S, 400 * S, 1, 2, 'a service that started after the socket was made'),
        (1, 0, 300 * S, 200 * S, 400 * S, 0, 3, 'a stranger outside any sign-in that started after the socket was made'),
        (1, 2, 300 * S, 200 * S, 400 * S, 1, 1, 'a program of another sign-in that started after the socket was made'),
        (1, 1, 201 * S, 200 * S, 400 * S, 1, 0, 'a program that seems a second younger than its socket'),
        (1, 1, 203 * S, 200 * S, 400 * S, 1, 2, 'a program three seconds younger than its socket'),
        (1, 1, 300 * S, 200 * S, 200 * S, 1, 0, 'a program that starts in the future (the clock was set back: the times say nothing)'),
        (1, 2, 300 * S, 200 * S, 200 * S, 1, 1, 'a program of another sign-in that starts in the future'),
        (1, 0, 300 * S, 200 * S, 200 * S, 0, 3, 'a stranger outside any sign-in that starts in the future'),
        (1, 1, 300 * S, 200 * S, 299 * S, 1, 2, 'a program that starts a second from now, after its socket'),
        (1, 0, 0, 200 * S, 201 * S, 1, 0, 'a service whose start Windows does not say'),
        (1, 1, 100 * S, 0, 201 * S, 1, 0, 'a program whose socket has no time')):
    got = k.cmd('may', mine, theirs, started, made, now, known)
    check(got == str(why), f'{what} is {SAYS[why]} [{got}]')

session = ctypes.c_ulong()
ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session))
mine = session.value

def through():
    """What this test gets: by CONNECT, by SOCKS and by a plain request."""
    status, c, page = connect(k.port, '127.77.0.10', site.port)
    who = http_on(c) if status == 200 else b''
    c.close()
    code, c = socks(k.port, '127.77.0.10', site.port)
    c.close()
    plain, _ = get(k.port, f'http://127.77.0.10:{site.port}/who')
    return status, who.startswith(b'127.77.'), page, code, plain

status, tunnelled, _, code, plain = through()
check(status == 200 and tunnelled and code == 0 and plain == 200, f'this sign-in is served: CONNECT {status}, SOCKS {code}, plain {plain}')
check(k.cmd('said', 'sign-in').startswith('0 '), 'and nothing is said about it')

k.cmd('set', 286, mine + 7)
before = len(site.peers)
status, _, page, code, plain = through()
check(status == 403 and b'sign-in' in page and b'127.77' not in page, f'somebody else is turned away with a sentence: CONNECT {status} {page[-90:]}')
check(code == 2, f'SOCKS says "not allowed": {code}')
check(plain == 403, f'a plain request gets the same page: {plain}')
through()
settle(k)
check(len(site.peers) == before, 'nothing of theirs reached the site')
said = k.cmd('said', 'sign-in')
check(said.startswith('1 ') and said.endswith('.'), 'What happened says it once, however often they try: ' + said)

k.cmd('set', 286, mine)
status, tunnelled, _, code, plain = through()
check(status == 200 and tunnelled and code == 0 and plain == 200, 'back in its own sign-in, it is served again')

# A socket made by a program that has ended, used by another (its heir). Windows names the maker as
# the owner for as long as the connection lives, and keeps its id for it: the maker's sign-in decides.
def heir():
    told = WORK / 'heir.txt'
    told.unlink(missing_ok=True)
    subprocess.run([sys.executable, str(HERE / 'heir.py'), 'maker', str(k.port), f'127.77.0.10:{site.port}', str(told)], timeout=30, creationflags=NOWIN)
    end = time.time() + 20
    while time.time() < end and not (told.exists() and told.read_text().strip() != ''): time.sleep(0.1)
    return told.read_text().strip() if told.exists() else ''

got = heir()
check(got.startswith('HTTP/1.1 200'), 'the heir of a socket whose maker has ended is served, the maker being of this sign-in: ' + got[:40])
k.cmd('set', 286, mine + 7)
before = len(site.peers)
got = heir()
check(got.startswith('HTTP/1.1 403'), 'and turned away when the maker was of another: ' + got[:40])
settle(k)
check(len(site.peers) == before, 'nothing of it reached the site')
k.cmd('set', 286, mine)
check('sign-in' in k.cmd('refusal', 1) and 'belongs' not in k.cmd('refusal', 1), 'the sentence for somebody else: ' + k.cmd('refusal', 1))
check('sign-in' in k.cmd('refusal', 2) and 'belongs' in k.cmd('refusal', 2), 'the sentence for a connection that is nobody\'s: ' + k.cmd('refusal', 2))
check('sign-in' in k.cmd('refusal', 3) and 'SSH' in k.cmd('refusal', 3) and 'belongs' not in k.cmd('refusal', 3), 'the sentence for a stranger outside any sign-in: ' + k.cmd('refusal', 3))
check(len({k.cmd('refusal', n) for n in (1, 2, 3)}) == 3 and all(k.cmd('refusal', n).endswith('.') and len(k.cmd('refusal', n)) < 300 for n in (1, 2, 3)), 'three sentences, each its own')
status, tunnelled, _, code, plain = through()
check(status == 200 and tunnelled and code == 0 and plain == 200, 'and this test is served as before')

# Whose a connection is goes by both its addresses and both its port numbers. A caller that takes the
# proxy's own port number as its own, from another loopback address, has the same pair of numbers as
# knet's end of that very connection: it must not pass as knet. Shown with a rule that blocks this test's
# program: taken for knet, it would be let through.
def from_there(address, port):
    c = socket.socket()
    c.settimeout(30)
    try:
        c.bind((address, port))
        c.connect(('127.0.0.1', k.port))
        c.sendall(f'CONNECT 127.77.0.10:{site.port} HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
        return c.recv(200).decode(errors='replace').split('\r\n')[0]
    except OSError as e:
        return 'no answer: %s' % e
    finally:
        c.close()

check(from_there('127.0.0.2', 0).startswith('HTTP/1.1 200'), 'a caller from another loopback address is served like any program of this sign-in')
rule = int(k.cmd('rule', 1, 'python.exe', 3))
got = [from_there('127.0.0.1', 0), from_there('127.0.0.2', 0)] + [from_there('127.0.0.%d' % n, k.port) for n in (2, 3, 4, 5)]
check(all(x.startswith('HTTP/1.1 403') for x in got), "a blocked program stays blocked, also when it takes knet's own port number as its own: " + ' | '.join(x[:24] for x in got))
k.cmd('unrule', rule)
k.cmd('set', 286, mine + 7)
got = [from_there('127.0.0.%d' % n, k.port) for n in (2, 3)]
check(all(x.startswith('HTTP/1.1 403') for x in got), 'and somebody else stays somebody else that way: ' + ' | '.join(x[:24] for x in got))
k.cmd('set', 286, mine)
settle(k)

check(settle(k) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
