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

# The rule. mine: knet's sign-in. theirs: the caller's; -1 Windows does not say whose connection
# it is, -2 the program is gone or not ours to see.
for mine, theirs, served, what in ((1, 1, True, 'a program of the same sign-in'), (1, 0, True, "one of Windows' services"),
                                   (1, 2, False, 'a program of another sign-in'), (3, 1, False, 'a program of the first sign-in, seen from the third'),
                                   (1, -1, True, 'a connection Windows does not name'), (1, -2, False, 'a program that is gone or not ours to see'),
                                   (0, 0, True, 'a service, when knet itself runs among them'), (-1, 2, True, 'anybody, when knet does not know its own sign-in')):
    check(k.cmd('may', mine, theirs) == ('1' if served else '0'), f'{what} is {"served" if served else "turned away"}')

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

check(settle(k) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
