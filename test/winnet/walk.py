# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Random words and events for the real helper code with its dry switch; the
plan is replayed and checked. python helper_walk.py <runs> <words per run> [fail]
Build first: sh winnet/build.sh"""
import collections
import pathlib
import random
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
src = (HERE / 'check.py').read_text()
exec(src[:src.index('def run(name, body):')])  # State, block_complete

RUNS, N = int(sys.argv[1]), int(sys.argv[2])
FAIL = len(sys.argv) > 3
EXE = str(HERE / 'winnet.exe')
SERVERS = ['203.0.113.7,2001:db8::7', '203.0.113.7', '198.51.100.9', '2001:db8::7', '198.51.100.9,203.0.113.7', 'local']
found = collections.OrderedDict()


def script(rnd):
    out = []
    for _ in range(N):
        w = rnd.choices(['up', 'keep', 'down', 'addresses', '@net', '@tick', '@dead', '@trialover', 'bye', '@lost'],
                        [40, 5, 12, 8, 10, 8, 5, 4, 1, 1])[0]
        if w == 'up':
            w = f'up {rnd.choice(SERVERS)} {rnd.choice([443, 8443])} {rnd.randint(0, 1)} {rnd.randint(0, 1)} {rnd.randint(0, 1)} {int(rnd.random() < 0.3)}'
        elif w == 'addresses':
            w = f'addresses {rnd.choice([0, 1, 3])}'
        elif w == '@net':
            w = f'@net {rnd.choice([0, 1, 1, 2, 3])}'
        out.append(w)
        if w in ('bye', '@lost'):
            break
    return out


def replay(seed, words, fail_at):
    r = subprocess.run([EXE, 'walk', str(fail_at), *words], capture_output=True, text=True, timeout=60, creationflags=0x08000000)
    lines = r.stdout.splitlines()
    s = State()
    kill = lan = True
    want = (True, True)
    got, done, changing, servers, failed, net = None, 0, False, [], False, 1
    hist = []

    def note(key, more=''):
        if key not in found:
            found[key] = (seed, fail_at, hist[-10:], more)
            print(f'## {key} {more}\n   seed {seed} fail_at {fail_at}: {hist[-10:]}', flush=True)

    def end_word():
        if got is None:
            return
        if not got.startswith('@') and done != 1:
            note('a word without exactly one "done"', got)
        s_left = [x for x in s.left() if x != 'addresses' or any(a[0] == KNET for a in s.addresses)]
        if (got in ('down', 'bye') or got == '@lost-restored') and not failed and s_left:
            note('left behind after ' + got, str(s.left()))
        if got.startswith('up ') and not failed and done == 1 and s.adapter and s.pump:
            hosts = {r[1].split('/')[0] for r in s.routes if r[0] != KNET}
            now = [] if got.split()[1] == 'local' else got.split()[1].split(',')
            if net != 0:
                if set(now) - hosts:
                    note('a server without its own route after "up"', f'{set(now) - hosts} net={net}')
                if hosts - set(now):
                    note('a route to an old server stays after "up"', str(hosts - set(now)))
        if s.adapter and not s.dns and not failed:
            note('adapter without DNS', got)

    for line in lines:
        if line.startswith('GOT ') or line.startswith('MARK '):
            end_word()
            got = line.split(' ', 1)[1]
            hist.append(got)
            done, changing = 0, got.startswith('up ') and s.adapter
            if got.startswith('@net '):
                net = int(got.split()[1])
            if got.startswith('up '):
                w = got.split()
                want = (w[3] == '1', w[4] == '1')
            if got == 'end':
                got = '@end'
            if got.startswith('lost-'):
                got = '@' + got
        if line.startswith('SAY done'):
            done += 1
        if not line.startswith('PLAN '):
            continue
        call = line[5:]
        if call.endswith(' -> FAILED'):
            failed = True
            continue
        if changing and (call.startswith(('FwpmEngineClose0', 'WintunCloseAdapter', 'DeleteIpForwardEntry2 luid=4660')) or call.endswith('servers=none')):
            if not failed:
                note('a change opens a gap', call)
        s.apply(call)
        if call == 'FwpmTransactionCommit0':
            kill, lan = want
        if s.touched() and not (s.engine and s.filters) and not failed:
            note('network changed with no block in place', call)
        if s.filters and s.pending is None:
            bad.clear()
            block_complete(s.filters, kill, lan, False, 'x')
            if bad:
                note('block incomplete', bad[0])
    end_word()
    if r.returncode != 0:
        note('the helper code crashed', f'{r.returncode} {words}')


total = 0
for seed in range(RUNS):
    rnd = random.Random(seed)
    words = script(rnd)
    total += len(words)
    replay(seed, words, rnd.randint(1, 250) if FAIL else 0)
print(f'{RUNS} runs, {total} words and events, {len(found)} kinds')
sys.exit(1 if found else 0)
