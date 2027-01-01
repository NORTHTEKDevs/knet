# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Holds 300 idle signed-in connections and says where the server's memory is."""
import collections, subprocess, sys
sys.argv = ['cli', sys.argv[1], 'none']
exec(open('/root/t/cli.py').read().split("{'basic'")[0])


def maps():
    rows, name, size = collections.Counter(), '', 0
    count = collections.Counter()
    for x in open('/proc/%d/smaps' % main_pid()):
        f = x.split()
        if not f[0].endswith(':'):
            lo, hi = (int(v, 16) for v in f[0].split('-'))
            name, size = (f[5] if len(f) > 5 else 'anon'), (hi - lo) // 1024
        elif f[0] == 'Rss:' and int(f[1]):
            k = (name, size if name == 'anon' and size < 9000 else 'big')
            rows[k] += int(f[1])
            count[k] += 1
    return rows, count


a, _ = maps()
from_ = None
held = [srv.signin(timeout=30) for i in range(300)]
time.sleep(2)
b, n = maps()
for k, v in (b - a).most_common(14):
    print('%8d KB  in %4d mappings  %s of size %s KB   %.1f KB per connection' % (v, n[k], k[0], k[1], v / 300))


def resident_parts(pid, want=3):
    """For a few thread-sized mappings: which pages are resident, as distances from the top."""
    out = []
    for x in open('/proc/%d/maps' % pid):
        f = x.split()
        lo, hi = (int(v, 16) for v in f[0].split('-'))
        if len(f) == 5 and 2300 <= (hi - lo) // 1024 <= 2440 and len(out) < want:
            with open('/proc/%d/pagemap' % pid, 'rb') as pm:
                pm.seek(lo // 4096 * 8)
                raw = pm.read((hi - lo) // 4096 * 8)
            runs = []
            for i in range(len(raw) // 8):
                if raw[i * 8 + 7] & 0x80:
                    kb = (hi - lo) // 1024 - i * 4
                    if runs and runs[-1][1] == kb + 4:
                        runs[-1][1] = kb
                    else:
                        runs.append([kb, kb])
            out.append(((hi - lo) // 1024, runs))
    return out


print(open('/sys/kernel/mm/transparent_hugepage/enabled').read().strip())
print([x for x in open('/proc/%d/smaps_rollup' % main_pid()).read().splitlines() if 'Huge' in x and ' 0 kB' not in x])
for size, runs in resident_parts(main_pid()):
    print('mapping of %d KB, resident ranges (KB below its top, from-to):' % size, runs)
