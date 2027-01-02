# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Strangers: silence, slow bytes, garbage, wrong token, floods. None of it keeps the user out."""
import os, select, socket, ssl, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def until_closed(s, limit=15):
    """(seconds, what arrived) until the server closes."""
    t0, got = time.time(), b''
    s.settimeout(limit)
    try:
        while d := s.recv(4096):
            got += d
    except socket.timeout:
        raise AssertionError('still open after %d s' % limit)
    except (ConnectionError, ssl.SSLError):
        pass
    return time.time() - t0, got


def closed_now(socks):
    """Which of these plain sockets the server has closed."""
    out = []
    for i in range(0, len(socks), 400):
        r = select.select(socks[i:i + 400], [], [], 0)[0]
        out += r
    return set(out)


def works(srv, site, source):
    t0 = time.time()
    c = srv.open('127.77.0.10', site.port, source=source, timeout=10)
    c.sendall(b'echo\nx')
    assert exact(c, 1) == b'x'
    c.close()
    return time.time() - t0


def made_room(srv, held, source):
    """One more from a full place: it stays, the one that waited longest is closed."""
    one = tcp_to((srv.ip, srv.port), source, 5)
    time.sleep(0.5)
    gone = closed_now(held + [one])
    assert gone == {held[0]}, 'closed: %s, the newcomer %s' % ([held.index(x) for x in gone if x in held], 'too' if one in gone else 'not')
    return one


def raced(srv, source):
    """Sign-ins while others from the same address push for the same places.
    Who got a welcome must never be cut."""
    stop, made = threading.Event(), [0]

    def push():
        held = []
        while not stop.is_set() and made[0] < 2500:
            try:
                held.append(tcp_to((srv.ip, srv.port), source, 5))
                made[0] += 1
            except OSError:
                pass
            if len(held) > 4:
                held.pop(0).close()
            time.sleep(0.002)
        for x in held:
            x.close()

    ts = [threading.Thread(target=push) for _ in range(3)]
    for t in ts:
        t.start()
    signed, evicted = [], 0
    try:
        for i in range(300):
            try:
                c = srv.signin(source=source, timeout=10)
            except (OSError, ssl.SSLError, ConnectionError):
                evicted += 1
                continue
            signed.append(c)
            assert srv.ask(c, 3)[0] == 0, 'cut right after the welcome'
            if len(signed) > 40:
                c = signed.pop(0)
                assert srv.ask(c, 3)[0] == 0, 'a signed-in client was cut'
                c.close()
    finally:
        stop.set()
        for t in ts:
            t.join()
    for c in signed:
        assert srv.ask(c, 3)[0] == 0, 'a signed-in client was cut'
        c.close()
    return 300 - evicted, evicted, made[0]


def race():
    with Server('race', conf=['waiting = 2', 'waiting_each = 2', 'signin_seconds = 3']) as srv, SoakLock():
        ok, evicted, pushed = raced(srv, '127.77.8.1')
        print('   %d sign-ins, %d pushed out before them, %d connections pushing' % (ok, evicted, pushed))
        assert ok >= 20 and evicted >= 1, 'the race did not happen'
        assert srv.alive()
        print('ok nobody who got a welcome was cut')


def main():
    site = Site()
    with Server('strangers', conf=['signin_seconds = 3', 'bad_minutes = 1']) as srv:
        base = usage(srv.p.pid)
        print('   idle: %d KB, %d handles, %d threads' % base)

        s = tcp_to((srv.ip, srv.port), '127.77.1.1')
        t, got = until_closed(s)
        assert 2.5 < t < 4 and not got, (t, got)
        print('ok silence: closed after %.1f s' % t)

        s = srv.tls('127.77.1.2')
        t, got = until_closed(s)
        assert 2.5 < t < 4 and not got, (t, got)
        print('ok silence after TLS: %.1f s' % t)

        for what in ('before TLS', 'after TLS'):
            t0 = time.time()
            if what == 'before TLS':
                s = tcp_to((srv.ip, srv.port), '127.77.1.3')
                inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                o = CTX.wrap_bio(inc, out)
                try:
                    o.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                drip = out.read()
            else:
                s = srv.tls('127.77.1.4')
                drip = b'\x02' + srv.token
            sent = 0
            try:
                while time.time() - t0 < 10:
                    s.sendall(drip[sent:sent + 1])
                    sent += 1
                    s.settimeout(1)
                    try:
                        if not s.recv(100):
                            break
                    except socket.timeout:
                        pass
            except (ConnectionError, ssl.SSLError):
                pass
            assert 2.5 < time.time() - t0 < 4.6, time.time() - t0
            print('ok one byte a second %s: gone after %.1f s' % (what, time.time() - t0))

        s = tcp_to((srv.ip, srv.port), '127.77.1.5')
        s.sendall(os.urandom(3000))
        t, _ = until_closed(s)
        assert t < 3.5
        print('ok garbage instead of TLS: closed after %.2f s' % t)

        for name, hello in (('version', b'\x03' + srv.token), ('token', b'\x02' + os.urandom(32))):
            s = srv.tls('127.77.1.6')
            s.sendall(hello + request(3))
            t, got = until_closed(s)
            assert 2.5 < t < 4 and not got, (t, got)
            print('ok wrong %s: no answer, closed after %.1f s' % (name, t))

        # wrong tokens never shut anybody out: the user may share the address
        wrong = []
        for i in range(20):
            x = srv.tls('127.77.2.5')
            x.sendall(b'\x02' + os.urandom(32))
            wrong.append(x)
            time.sleep(0.02)
        time.sleep(0.3)
        works(srv, site, '127.77.2.5')
        assert 'shut' not in srv.log.read_text()
        print('ok 20 wrong tokens from one address: the user behind it signs in at once')
        for x in wrong:
            x.close()

        # 8 may wait from one address: one more, and the oldest of them goes
        time.sleep(3.5)
        eight = []
        for i in range(8):
            eight.append(tcp_to((srv.ip, srv.port), '127.77.3.1'))
            time.sleep(0.02)
        time.sleep(0.3)
        one = made_room(srv, eight, '127.77.3.1')
        took = works(srv, site, '127.77.3.1')
        assert took < 1, took
        for x in eight + [one]:
            x.close()
        print('ok 8 idle from the user\'s own address: the oldest makes room, the user signs in (%.2f s)' % took)

        # also one that finished TLS and is silent before its token
        time.sleep(3.5)
        eight = []
        for i in range(8):
            eight.append(srv.tls('127.77.3.2'))
            time.sleep(0.02)
        t0 = time.time()
        works(srv, site, '127.77.3.2')
        first, _ = until_closed(eight[0], 5)
        assert time.time() - t0 < 1.5, 'the oldest was not closed (%.1f s)' % (time.time() - t0)
        eight[7].settimeout(0.3)
        try:
            eight[7].recv(1)
            raise AssertionError('the newest was closed')
        except socket.timeout:
            pass
        for x in eight:
            x.close()
        print('ok 8 silent after TLS: the oldest is closed for the next one')

        works(srv, site, '127.77.9.9')  # the real client has signed in once
        with SoakLock():
            for name, sources in (('300 from one address', ['127.77.4.1'] * 300),
                                  ('600 from 120 addresses', ['127.77.%d.%d' % (5, 1 + i % 120) for i in range(600)])):
                time.sleep(4)
                t0 = time.time()
                flood = [tcp_to((srv.ip, srv.port), a, 5) for a in sources]
                time.sleep(0.4)
                gone = closed_now(flood)
                open_ = len(flood) - len(gone)
                during = usage(srv.p.pid)
                took = works(srv, site, '127.77.9.9')
                print('ok %s: %d held, the rest closed; the real client signed in and echoed in %.2f s; %d KB, %d threads'
                      % (name, open_, took, during[0], during[2]))
                assert open_ == (8 if 'one' in name else 256), open_
                assert during[2] <= base[2] + open_ + 4
                assert sum(x in gone for x in flood[-open_:]) <= 2, 'the newest ones were not the ones kept'
                took = works(srv, site, '127.77.9.200')
                assert took < 2, took
                print('ok    and an address that never signed in too, in %.2f s' % took)
                time.sleep(4)
                assert len(closed_now(flood)) == len(flood), 'some are still open after the limit'
                for x in flood:
                    x.close()
            # an address that signed in before is not pushed out by strangers
            time.sleep(4)
            known = tcp_to((srv.ip, srv.port), '127.77.9.9', 10)
            time.sleep(0.2)
            flood = [tcp_to((srv.ip, srv.port), '127.77.%d.%d' % (7, 1 + i % 100), 5) for i in range(600)]
            time.sleep(0.5)
            assert known not in closed_now([known]), 'a known address was pushed out by strangers'
            c = CTX.wrap_socket(known, server_hostname='knet')
            c.sendall(b'\x02' + srv.token)
            assert exact(c, 35)[0] == 0
            c.close()
            for x in flood:
                x.close()
            print('ok 600 strangers while a known address signs in: it is not pushed out')
        time.sleep(1)
        # the runtime lets go of finished threads' handles at the next spawn. On a PC that is busy with
        # other tests the last threads need a moment longer to end: up to 20 seconds are waited for them.
        end = time.time() + 20
        while True:
            works(srv, site, '127.77.9.201')
            time.sleep(0.5)
            after = usage(srv.p.pid)
            if (after[2] <= base[2] + 1 and after[1] <= base[1] + 12) or time.time() > end:
                break
            time.sleep(1)
        assert after[2] <= base[2] + 1 and after[1] <= base[1] + 12, (base, after)
        print('ok afterwards: %d KB, %d handles, %d threads' % after)


    # waiting from server.conf; bad_tokens and bad_minutes are read and ignored
    with Server('strangers2', conf=['waiting = 4', 'waiting_each = 2', 'bad_tokens = 1', 'bad_minutes = 10', 'signin_seconds = 3']) as srv:
        four = []
        for i in range(4):
            four.append(tcp_to((srv.ip, srv.port), '127.77.6.%d' % (1 + i // 2)))
            time.sleep(0.05)
        time.sleep(0.3)
        assert not closed_now(four)
        one = made_room(srv, four, '127.77.6.9')
        for x in four + [one]:
            x.close()
        time.sleep(3.5)
        s = srv.tls('127.77.6.9')
        s.sendall(b'\x02' + bytes(32))
        time.sleep(0.3)
        srv.signin(source='127.77.6.9').close()
        print('ok waiting and waiting_each are read from server.conf; bad_tokens and bad_minutes are ignored')

    race()

    # an IPv6 client: the whole /64 counts as one (only ::1 can be tried here)
    with Server('strangers6', ip='::1', prefix='', conf=['signin_seconds = 3']) as srv:
        works6 = srv.signin()
        assert srv.ask(works6, 3)[0] == 0
        print('ok the server also serves over IPv6')
    print('PASS strangers')


if __name__ == "__main__":
    race() if "race" in sys.argv else main()
