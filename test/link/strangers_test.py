# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Another program on the port: silent, garbage, wrong secret, slow, many at
once. None gets anything useful and the real ones keep working."""
import os, random, socket, struct, threading, time
from common import *
from pump_side import *

if os.path.exists(os.path.join(tmp, 'helper.log')):
    os.remove(os.path.join(tmp, 'helper.log'))
d = Driver()

def raw(data=b''):
    s = socket.create_connection(('127.0.0.1', port))
    s.settimeout(12)
    if data:
        s.sendall(data)
    return s

def until_closed(s):
    """(bytes it got, seconds until the other side closed)"""
    t = time.time()
    got = b''
    try:
        while True:
            x = s.recv(4096)
            if not x:
                break
            got += x
    except socket.timeout:
        return got, 99
    except OSError:
        pass
    return got, time.time() - t

def real():
    """A refused kind-1 connection: the status byte shows we were let in."""
    t = time.time()
    s = inner(port, secret, 1, '127.0.0.1', 9)
    r = read(s, 1)
    s.close()
    return r == b'\x03' and time.time() - t < 1

def shut(s):
    s.setblocking(False)
    try:
        return s.recv(100) == b''
    except BlockingIOError:
        return False
    except OSError:
        return True

try:
    port, secret = secret_of(d)
    check(real(), 'a real connection is let in')

    got, t = until_closed(raw())
    check(got == b'' and 4.5 < t < 6.5, 'silence: closed after 5 s, nothing said', (got, t))
    got, t = until_closed(raw(random.randbytes(53)))
    check(got == b'' and t < 1, 'garbage: closed at once, nothing said', (got, t))
    hello = bytes([1]) + bytes(20)
    for what, bad in (('wrong secret', bytes(32) + hello), ('last byte wrong', secret[:-1] + bytes([secret[-1] ^ 1]) + hello),
                      ('unknown kind', secret + bytes([9]) + bytes(20))):
        got, t = until_closed(raw(bad))
        check(got == b'' and t < 1, f'{what}: nothing said', (got, t))
    got, t = until_closed(raw(secret[:20]))
    check(got == b'' and 4.5 < t < 6.5, 'half a hello: closed after 5 s', (got, t))

    s = raw()
    t = time.time()
    closed = False
    for i in range(53):
        try:
            s.sendall(bytes([secret[i % 32]]))
            time.sleep(0.4)
            if shut(s):
                closed = True
                break
        except OSError:
            closed = True
            break
    check(closed and time.time() - t < 6.5, 'one byte at a time: closed by 5 s', (closed, time.time() - t))

    for what, line in (('helper hello, then silence', b'knet-helper 1 ' + b'a' * 32 + b'\n'),
                       ('helper hello without an end', b'knet-helper 1 aaaa')):
        got, t = until_closed(raw(line))
        check(t < 6.5 and b'state' not in got, f'{what}: closed by 5 s', (got, t))
    s = raw(b'knet-helper 1 ' + b'a' * 32 + b'\n')
    proof = s.makefile('rb').readline()
    s.sendall(b'0' * 64 + b'\n')
    got, t = until_closed(s)
    check(t < 1, 'a wrong helper proof: closed', (got, t))
    check(secret.hex().encode() not in proof, 'the secret itself is never sent')
    check(d('state').startswith('on'), 'the real helper is still the helper', d('state'))

    # 500 at once, all connected before any has proven itself
    burst = [raw() for _ in range(500)]
    time.sleep(0.3)
    hello500 = secret + bytes([1]) + struct.pack('>H', 1) + mapped('127.0.0.1') + struct.pack('>H', 9)
    for s in burst:
        try:
            s.sendall(hello500)
        except OSError:
            pass
    good = 0
    for s in burst:
        try:
            good += s.recv(1) == b'\x03'
        except OSError:
            pass
        s.close()
    check(good == 500, f'500 connections at once: {good} answered, none reset', good)
    time.sleep(1)

    # the real ones stay while strangers crowd in
    keep = inner(port, secret, 4, '10.99.0.1', 53)
    read(keep, 1)
    many = [raw() for _ in range(200)]
    time.sleep(0.7)
    open_now = sum(1 for s in many if not shut(s))
    check(open_now == 200, f'200 unproven at once are all given their 5 s ({open_now} of 200)', open_now)
    check(all(real() for _ in range(20)), '200 strangers: real ones are still let in at once')
    d('bye')
    mode('approve')
    d('ask')
    r = d.wait_state('on', 5)
    check(r.startswith('on'), '200 strangers: the helper still gets in', r)
    time.sleep(5.5)
    open_now = sum(1 for s in many if not shut(s))
    check(open_now == 0, 'all strangers are gone after 5 s', open_now)
    for s in many:
        s.close()
    keep.settimeout(0.2)
    try:
        alive = keep.recv(1) != b''
    except (socket.timeout, TimeoutError):
        alive = True
    check(alive, 'a connection that proved itself was not closed')

    # strangers arriving all the time
    stop = False
    held = []
    def flood():
        while not stop:
            try:
                held.append(raw())
            except OSError:
                pass
            while len(held) > 100:
                held.pop(0).close()
            time.sleep(0.02)
    th = [threading.Thread(target=flood) for _ in range(1)]
    for x in th:
        x.start()
    time.sleep(2)
    good = 0
    for _ in range(60):
        try:
            good += real()
        except (OSError, EOFError):
            pass
        time.sleep(0.02)
    stop = True
    for x in th:
        x.join()
    check(good == 60, f'a steady stream of strangers: {good} of 60 real ones let in', good)
    for s in held:
        s.close()
    time.sleep(1)
    check(real() and d.alive(), 'the program is still there')
finally:
    d.close()
done()
