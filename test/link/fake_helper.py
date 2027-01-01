# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Plays the elevated helper: the same greeting and words, no rights, no
changes. How it behaves is read from mode.txt; what it was given and what it
heard go to helper.log."""
import hashlib, hmac, os, secrets, socket, sys, time

here = os.path.dirname(os.path.abspath(__file__))
def log(*a):
    with open(os.path.join(here, 'tmp', 'helper.log'), 'a', encoding='utf-8') as f:
        print(*a, file=f, flush=True)

mode = open(os.path.join(here, 'tmp', 'mode.txt')).read().strip()
_, port, secret = sys.argv[1:4]
log('started', port, secret, mode, len(sys.argv))
if mode == 'refuse':
    sys.exit(1)
if mode == 'never':
    time.sleep(90)
    sys.exit(0)
if mode == 'slow':
    time.sleep(3)

key = bytes.fromhex(secret)
if mode == 'wrong':
    key = bytes(32)
mac = lambda text: hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
s = socket.create_connection(('127.0.0.1', int(port)))
f = s.makefile('rb')
def send(data):
    s.sendall(data.encode() + b'\n' if isinstance(data, str) else data)
mine = secrets.token_hex(16)
send('knet-helper 1 ' + mine)
reply = f.readline().decode().split()
if len(reply) != 2:
    log('no answer to the hello')
    sys.exit(1)
if mode != 'wrong' and reply[0] != mac('knet program ' + mine):
    log('program proof wrong')
    sys.exit(1)
proof = mac('knet helper ' + reply[1])
if mode == 'together':
    # the proof and the first word in one piece, as they arrive on a busy machine
    send((proof + '\nstate off The helper is ready.\n').encode())
else:
    send(proof)
if mode == 'wrong':
    log('closed', f.readline())
    sys.exit(1)
if mode == 'mute':
    log('closed', f.readline())
    sys.exit(0)
if mode != 'together':
    send('state off The helper is ready.')

def garbage():
    send(b'\xff\xfe\x00 nonsense\n')
    send('state sideways what')
    send('state')
    send('')
    send('addresses ,,,not-an-address,')
    send(b'state up broken \xc3\n')

while True:
    line = f.readline()
    if not line:
        log('link closed')
        break
    w = line.decode().split()
    log('heard', line.decode().strip())
    if mode == 'slow':
        time.sleep(1)
    if mode == 'garbage':
        garbage()
    if mode == 'long':
        send('x' * 10000)
        time.sleep(5)
        break
    if w[0] == 'up':
        assert len(w) == 7, line
        if mode == 'die':
            sys.exit(7)
        if mode == 'failup':
            send('state failed Could not create the knet network adapter.')
            send('done Could not create the knet network adapter.')
        elif mode == 'partly':
            # a change in place that could not be made: the old state stays
            send('done The new block could not be set.')
        elif mode == 'blockedup':
            send('state blocked There is no network. knet goes on by itself when it is back.')
            send('done')
        elif mode == 'longsay':
            send('state failed ' + 'é' * 1900)
            send('done ' + 'é' * 1900)
        elif mode == 'trialodd':
            send('state up')
            send('trial 60')
            send('done')
            time.sleep(0.5)
            send('trial over')
            send('trial 60')
            send('trial 0')
        else:
            send('state up Kill switch on, 12 filters.')
            if w[6] == '1':
                send('trial 60')
            send('done')
            if mode == 'trialover':
                time.sleep(1)
                send('trial over')
                send('state off The minute is over. The normal connection is back.')
            if mode == 'trialdie':
                time.sleep(1)
                sys.exit(7)
    elif w[0] == 'keep':
        if mode == 'twice':
            send('done')
            send('done')
            continue
        if mode == 'late':
            time.sleep(11)
            send('done This is the late answer.')
            continue
        send('trial 0')
        send('done')
    elif w[0] == 'down':
        send('trial 0')
        send('state off The normal connection is back.')
        send('done')
    elif w[0] == 'addresses':
        n = int(w[1])
        send('addresses ' + ','.join(f'2001:db8:1:1::{16 + i:x}' for i in range(n)))
        send('done')
        if mode == 'news':
            time.sleep(0.3)
            send('addresses 2001:db8:2:2::1')
            time.sleep(0.5)
            send('addresses ')
    elif w[0] == 'bye':
        if mode == 'byetrial':
            # it was still setting the trial up when "bye" came
            send('trial 60')
            break
        send('state off The helper has ended.')
        send('done')
        break
    if mode == 'dielater':
        time.sleep(1)
        sys.exit(7)
