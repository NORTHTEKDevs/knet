# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Stands in for the elevated helper: the same greeting and words, no rights, no
changes. How it behaves is read from <KNET_TEST>/helper.mode, also while it
runs; what it heard goes to <KNET_TEST>/helper.log. A list in
<KNET_TEST>/helper.addresses is sent without being asked, and "down" removes
<KNET_TEST>/leftover as the real one removes the adapter."""
import hashlib
import hmac
import os
import secrets
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from beside import add_line

folder = os.environ['KNET_TEST']


def mode():
    try:
        with open(os.path.join(folder, 'helper.mode')) as f:
            return f.read().strip()
    except OSError:
        return ''


def log(*a):
    add_line(os.path.join(folder, 'helper.log'), ' '.join(map(str, a)))


_, port, secret = sys.argv[1:4]
start = mode()
log('started', start)
if start == 'refuse':
    sys.exit(1)
if start == 'asking':
    while mode() == 'asking':
        time.sleep(0.1)

key = bytes.fromhex(secret)
mac = lambda text: hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
s = socket.create_connection(('127.0.0.1', int(port)))
f = s.makefile('rb')
lock = threading.Lock()


def send(line):
    with lock:
        s.sendall(line.encode() + b'\n')


mine = secrets.token_hex(16)
send('knet-helper 1 ' + mine)
reply = f.readline().decode().split()
assert reply[0] == mac('knet program ' + mine), 'program proof wrong'
send(mac('knet helper ' + reply[1]))
send('state off The helper is ready.')
up = False
trial = None


def seconds():
    """How long a trial lasts; the real one takes 60."""
    try:
        with open(os.path.join(folder, 'helper.trial')) as f:
            return float(f.read())
    except (OSError, ValueError):
        return 60


def ran_out():
    global up, trial
    up, trial = False, None
    log('trial over')
    send('trial over')
    send('state off The minute is over. The normal connection is back.')


def trial_end():
    global trial
    if trial:
        trial.cancel()
        trial = None
        send('trial 0')


def held_addresses():
    try:
        with open(os.path.join(folder, 'helper.addresses')) as f:
            return f.read()
    except OSError:
        return None


def watch():
    last = mode()
    listed = held_addresses()
    while True:
        time.sleep(0.1)
        other = held_addresses()
        if other is not None and other != listed:
            listed = other
            send(('addresses ' + other.strip()).strip())
        now = mode()
        if now == last:
            continue
        last = now
        if now == 'die':
            os._exit(7)
        if now == 'blocked' and up:
            send('state blocked The packet process stopped.')
        if now == '' and up:
            send('state up Kill switch on.')


threading.Thread(target=watch, daemon=True).start()
while True:
    line = f.readline()
    if not line:
        break
    w = line.decode().split()
    log('heard', line.decode().strip())
    if w[0] == 'up':
        # up <addresses|local> <port> <kill> <lan> <quic> <trial>; also while up
        assert len(w) == 7, line
        now = mode()
        if now == 'failup' and not up:
            send('state failed Could not create the knet network adapter.')
            send('done Could not create the knet network adapter.')
        elif now == 'failchange' and up:
            send('done The change could not be made.')
        else:
            first, up = not up, True
            if now == 'blocked':
                send('state blocked The packet process stopped.')
            else:
                send('state up Kill switch ' + ('on.' if w[3] == '1' else 'off.'))
            if first and w[6] == '1':
                n = seconds()
                send(f'trial {max(1, round(n))}')
                trial = threading.Timer(n, ran_out)
                trial.daemon = True
                trial.start()
            send('done')
    elif w[0] == 'keep':
        trial_end()
        send('done')
    elif w[0] == 'down':
        if mode() == 'slowdown':
            time.sleep(3)
        if mode() == 'faildown':
            send('done The network adapter could not be removed.')
            continue
        up = False
        trial_end()
        try:
            os.remove(os.path.join(folder, 'leftover'))
        except OSError:
            pass
        send('state off The normal connection is back.')
        send('done')
    elif w[0] == 'addresses':
        send('addresses ' + ','.join(f'2001:db8:77:1::{i + 1:x}' for i in range(int(w[1]))))
        send('done')
    elif w[0] == 'bye':
        break
log('ended')
