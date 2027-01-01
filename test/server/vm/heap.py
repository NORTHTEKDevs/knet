# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
import collections, re, subprocess, sys
pid = int(subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', 'knet']))
data = b''
with open('/proc/%d/mem' % pid, 'rb') as mem:
    for x in open('/proc/%d/maps' % pid):
        f = x.split()
        lo, hi = (int(v, 16) for v in f[0].split('-'))
        if 'r' in f[1] and 'w' in f[1] and (len(f) < 6 or f[5] == '[heap]'):
            try:
                mem.seek(lo)
                data += mem.read(hi - lo)
            except OSError:
                pass
print('writable anonymous memory: %d KB' % (len(data) // 1024))
words = collections.Counter(re.findall(rb'[ -~]{4,40}', data))
for w, n in words.most_common(12):
    print(n, w)
for name, pat in (('knet (the name the client asks for)', b'knet'),):
    print(name, data.count(pat))
# how full is the memory, and which allocation sizes hold the leftovers (musl's 8-byte group headers aside)
zero = sum(1 for i in range(0, len(data), 64) if data[i:i + 64] == bytes(64))
print('64-byte pieces that are all zero: %d of %d' % (zero, len(data) // 64))
at = [m.start() for m in re.finditer(rb'knet(?![0-9A-Za-z])', data)]
for i in at[len(at) // 2:len(at) // 2 + 3]:
    print(data[i - 64:i + 32].hex(' '))
