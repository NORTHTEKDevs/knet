# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Every state of the helper and every word, against fake_helper.py."""
import ctypes, hashlib, hmac, os, secrets, socket, time, winreg
from common import *

def helper_hello(port, key):
    """The helper's side of the hello, from this program."""
    s = socket.create_connection(('127.0.0.1', port))
    s.settimeout(3)
    f = s.makefile('rb')
    mac = lambda t: hmac.new(key, t.encode(), hashlib.sha256).hexdigest()
    mine = secrets.token_hex(16)
    s.sendall(f'knet-helper 1 {mine}\n'.encode())
    reply = f.readline().decode().split()
    ok = len(reply) == 2 and reply[0] == mac('knet program ' + mine)
    if ok:
        s.sendall(mac('knet helper ' + reply[1]).encode() + b'\n')
    return s, f, ok

def closed(s):
    try:
        return s.recv(100) == b''
    except (socket.timeout, TimeoutError):
        return False
    except OSError:
        return True

def own_path():
    k = ctypes.WinDLL('kernel32')
    k.GetCurrentProcess.restype = ctypes.c_void_p
    buf = ctypes.create_unicode_buffer(1000)
    n = ctypes.c_uint32(1000)
    k.QueryFullProcessImageNameW(ctypes.c_void_p(k.GetCurrentProcess()), 0, buf, ctypes.byref(n))
    return buf.value

if os.path.exists(os.path.join(tmp, 'helper.log')):
    os.remove(os.path.join(tmp, 'helper.log'))
d = Driver()
try:
    port = int(d('start'))
    check(port > 0, 'link_start gives a port', port)
    check(d('start') == str(port), 'a second start gives the same port')
    d('dry ' + bat())
    check(d('state') == 'off off ', 'off before asking', d('state'))
    r = d('up 203.0.113.5 443 1 1 1')
    check('not running' in r, 'up without a helper is a sentence', r)
    check(d('down') == '=', 'down without a helper is fine')
    check(d('addresses 3') == '0', 'no addresses without a helper')

    mode('approve')
    d('ask')
    r = d.wait_state('on')
    check(r == 'on off The helper is ready.', 'approve: on', r)
    started = helper_log().count('started')
    d('ask')
    time.sleep(0.5)
    check(helper_log().count('started') == started, 'no second question while one is on')
    r = d('up 203.0.113.5,2001:db8::5 443 1 0 1')
    check(r == '=', 'up works', r)
    check('heard up 203.0.113.5,2001:db8::5 443 1 0 1 0' in helper_log(), 'the up word', helper_log())
    check(d('trial') == '0', 'no trial without asking for one', d('trial'))
    r = d('up local 443 0 1 0 1')
    check(r == '=' and 'heard up local 443 0 1 0 1' in helper_log(), 'a second up, local, with a trial', (r, helper_log()[-80:]))
    check(d('trial') in ('59', '60'), 'the trial counts', d('trial'))
    check(d('keep') == '=' and d('trial') == '0', 'keep ends it', d('trial'))
    check(d('state') == 'on up Kill switch on, 12 filters.', 'state up', d('state'))
    r = d('addresses 3')
    check(r == '3 2001:db8:1:1::10 2001:db8:1:1::11 2001:db8:1:1::12', 'three addresses', r)
    check(d('addrseq') == '0', 'a list that was asked for is no news', d('addrseq'))
    r = d('addresses 500')
    check(r.startswith('64 '), 'at most 64 addresses', r[:30])
    check(d('addresses 0') == '0', 'none again')
    check(d('down') == '=', 'down works')
    check(d('state') == 'on off The normal connection is back.', 'state after down', d('state'))
    d('bye')
    r = d('state')
    check(r == 'off off The helper has ended.', 'bye: off', r)

    mode('together')
    d('ask')
    r = d.wait_state('on', 5)
    check(r == 'on off The helper is ready.', 'proof and first word in one piece: the word is not lost', r)
    d('bye')

    mode('refuse')
    d('ask')
    r = d.wait_state('refused')
    check(r.startswith('refused off The helper ended before it connected.'), 'refuse: refused', r)
    check(d('asksays').startswith('=The helper ended before'), 'and why it did not start', d('asksays'))

    d('dry C:/nowhere/none.exe')
    d('ask')
    r = d.wait_state('refused off Windows')
    check(r.startswith("refused off Windows could not start knet's helper."), 'cannot start: refused, and not the user\'s no', r)
    check(d('asksays').startswith('=Windows could not start'), 'and says why', d('asksays'))
    d('dry ' + bat())

    mode('slow')
    d('ask')
    check(d('state').startswith('asking'), 'slow: asking', d('state'))
    started = helper_log().count('started')
    d('ask')
    time.sleep(0.5)
    check(helper_log().count('started') == started + 1, 'no second question while asking', helper_log().count('started') - started)
    r = d('up 203.0.113.5 443 1 1 1')
    check(r == '=', 'up waits for a slow helper', r)
    d('bye')

    mode('slow')
    started = helper_log().count('started')
    d('ask')
    time.sleep(0.5)
    d('bye')
    check(d('state').startswith('asking'), 'bye while asking: still asking', d('state'))
    r = d.wait_state('off', 8)
    check(r == 'off off The helper has ended.' and 'heard bye' in helper_log().split('started')[-1], 'the late helper is told bye', r)
    d('ask')
    time.sleep(0.5)
    d('bye')
    d('ask')
    r = d.wait_state('on', 8)
    check(r.startswith('on') and helper_log().count('started') == started + 2, 'ask, bye, ask: one question, and it stays', (r, helper_log().count('started') - started))
    d('bye')

    mode('die')
    d('ask')
    d.wait_state('on')
    t = time.time()
    r = d('up 203.0.113.5 443 1 1 1')
    check('stopped before it answered' in r and time.time() - t < 5, 'dies in the middle: sentence at once', (r, time.time() - t))
    r = d('state')
    check(r.startswith('off '), 'dies in the middle: off', r)

    mode('dielater')
    d('ask')
    d.wait_state('on')
    check(d('up 203.0.113.5 443 1 1 1') == '=', 'up before it dies')
    r = d.wait_state('off failed', 5)
    check(r.startswith('off failed The helper stopped.'), 'a helper that dies while up: failed', r)
    r = d('down')
    check('not running' in r, 'down then says so', r)

    mode('late')
    d('ask')
    d.wait_state('on')
    r = d('keep')
    check('did not answer in time' in r, 'no answer in 10 s: a sentence', r)
    r = d('addresses 2')
    check(r.startswith('2 '), 'the late answer is not taken for the next word\'s', r)
    d('bye')

    mode('news')
    d('ask')
    d.wait_state('on')
    before = int(d('addrseq'))
    d('addresses 1')
    time.sleep(1)
    check(int(d('addrseq')) == before + 2, 'a list nobody asked for is news, also an empty one', (before, d('addrseq')))
    d('bye')

    for m in ('trialover', 'trialdie'):
        mode(m)
        d('ask')
        d.wait_state('on')
        check(d('up local 443 1 1 1 1') == '=', m + ': up')
        check(d('trial') in ('59', '60'), m + ': it counts', d('trial'))
        time.sleep(1.5)
        check(d('trial') == '-1', m + ': it ran out', (d('trial'), d('state')))
        d('ask')
        d.wait_state('on')
        check(d('trial') == '0', m + ': asking again forgets it', d('trial'))
        d('bye')

    for m in ('failup', 'partly', 'blockedup', 'longsay', 'garbage'):
        mode(m)
        d('ask')
        d.wait_state('on')
        r = d('up 203.0.113.5 443 1 1 1')
        if m == 'failup':
            check(r == '=Could not create the knet network adapter.', 'up failed: the sentence', r)
        elif m == 'partly':
            check(r == '=The new block could not be set.', 'a change that failed: the sentence', r)
        elif m == 'blockedup':
            check(r == '=' and d('state').startswith('on blocked There is no network.'), 'up without a network: worked, and blocked', (r, d('state')))
        elif m == 'longsay':
            check(r.startswith('=éé') and len(r) <= 501, 'a very long sentence is cut, whole characters', len(r))
        else:
            check(r == '=', 'garbage lines are passed over', r)
            check(d('addresses 2').startswith('2 '), 'addresses after garbage')
        d('bye')

    mode('twice')
    d('ask')
    d.wait_state('on')
    d('keep')
    time.sleep(0.3)
    r = d('addresses 2')
    check(r.startswith('2 '), 'a second "done" is not taken for the next word\'s', r)
    d('bye')

    mode('trialodd')
    d('ask')
    d.wait_state('on')
    check(d('up local 443 1 1 1 1') == '=', 'trial lines at odd moments: up')
    time.sleep(1.5)
    check(d('trial') == '-1', 'after "trial over" later trial lines change nothing', d('trial'))
    check(d('up local 443 1 1 1 0') == '=' and d('trial') in ('59', '60'), 'the next up starts afresh', d('trial'))
    d('bye')

    mode('byetrial')
    d('ask')
    d.wait_state('on')
    d('bye')
    time.sleep(0.5)
    check(d('trial') == '0', 'a trial line after "bye" is not a trial that ran out', d('trial'))

    # a second program that knows the secret, while the helper is connected
    mode('approve')
    d('ask')
    d.wait_state('on')
    port, key = secret_from_log()
    s, f, proved = helper_hello(port, key)
    time.sleep(0.5)
    check(proved and closed(s), 'a second helper is closed', proved)
    check(d('state').startswith('on off The helper is ready.'), 'the first one stays', d('state'))
    check(d('up 203.0.113.5 443 1 1 1') == '=' and 'heard up 203.0.113.5' in helper_log().split('started')[-1], 'and hears the next word', d('state'))
    d('bye')

    # not a stand-in: the helper must be the protected copy of knet
    d('dry ')
    s, f, proved = helper_hello(port, key)
    time.sleep(0.5)
    check(closed(s) and d('state').startswith('off '), 'another program with the secret is not the helper', d('state'))

    # the same when the service was asked: only the process of the service
    # (that this one is let in: test/service, with real processes)
    kept = r'Software\knet-test\link'
    for pid, what in ((None, 'the service was asked, none runs'), (0, 'its stand-in was asked, none runs'), (os.getpid(), 'its number belongs to another program')):
        if pid is None:
            d('via 1')
        else:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, kept) as k:
                winreg.SetValueEx(k, 'pid', 0, winreg.REG_DWORD, pid)
            d('via 1 owner|' + kept)
        s, f, proved = helper_hello(port, key)
        time.sleep(0.5)
        check(proved and closed(s), what + ': closed, secret or not')
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, kept)
    d('via 0')
    d('dry ' + bat())

    l = socket.socket()
    l.bind(('127.0.0.1', 0))
    l.listen(1)
    c = socket.create_connection(l.getsockname())
    ports = f'{c.getsockname()[1]} {l.getsockname()[1]}'
    mine = own_path()
    check(d(f'peeris {ports} {mine}') == 'true', 'the program at the other end of a connection: found', d(f'peeris {ports} {mine}'))
    check(d(f'peeris {ports} {mine.upper()}') == 'true', 'whatever the case of the letters')
    check(d(f'peeris {ports} {os.path.join(here, "linktest.exe")}') == 'false', 'another program: refused')
    check(d(f'peeris 1 2 {mine}') == 'false', 'no such connection: refused')
    # the same two port numbers at another address of the PC are another connection
    l2 = socket.socket()
    l2.bind(('127.0.0.2', 0))
    l2.listen(1)
    c2 = socket.socket()
    c2.bind(('127.0.0.3', 0))
    c2.connect(l2.getsockname())
    check(d(f'peeris {c2.getsockname()[1]} {l2.getsockname()[1]} {mine}') == 'false', 'the right port numbers at other addresses: refused')
    for s in (c, l, c2, l2):
        s.close()

    mode('long')
    d('ask')
    d.wait_state('on')
    t = time.time()
    r = d('up 203.0.113.5 443 1 1 1')
    check('stopped before it answered' in r and time.time() - t < 5, 'a line of 10000 bytes ends the link', r)

    mode('wrong')
    d('ask')
    r = d.wait_state('refused')
    check(r.startswith('refused'), 'wrong secret: never on', r)
    check("closed b''" in helper_log(), 'wrong secret: the link is closed', helper_log()[-200:])

    mode('never')
    d('ask')
    t = time.time()
    r = d.wait_state('refused', 75)
    check('did not start within a minute' in r and 58 < time.time() - t < 66, 'never connects: refused after a minute', (r, time.time() - t))

    mode('mute')
    d('ask')
    r = d.wait_state('refused', 75)
    check(r.startswith('refused'), 'one that connects and never speaks: refused', r)
    mode('approve')
    d('ask')
    check(d.wait_state('on', 5).startswith('on'), 'and it does not keep the next one out', d('state'))
    d('bye')

    mode('approve')
    d('ask')
    check(d.wait_state('on').startswith('on'), 'ask again after refused')
    d('bye')
    check(d.alive(), 'the program is still there')
finally:
    d.close()
done()
