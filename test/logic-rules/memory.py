# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Peak memory of a short and a long run of the same calls. Fails when the long
# run needs over 3 MB more, which would be about 17 bytes per extra round.
import ctypes, ctypes.wintypes as w, subprocess, sys, os

class PMC(ctypes.Structure):
    _fields_ = [('cb', w.DWORD), ('faults', w.DWORD)] + [(n, ctypes.c_size_t) for n in
        ('peak', 'ws', 'a', 'b', 'c', 'd', 'pagefile', 'peakpagefile')]

def peak(mode):
    p = subprocess.Popen([os.path.join(os.getcwd(), 'tests.exe'), mode], stdout=subprocess.DEVNULL,
                         creationflags=0x08000000)
    if p.wait(timeout=80) != 0:
        sys.exit('run failed')
    c = PMC()
    c.cb = ctypes.sizeof(c)
    ctypes.windll.psapi.GetProcessMemoryInfo(w.HANDLE(int(p._handle)), ctypes.byref(c), c.cb)
    return c.peakpagefile / 1e6

a, b = peak('mem-short'), peak('mem-long')
print('peak memory: %.1f MB after 20,000 rounds, %.1f MB after 200,000' % (a, b))
if b - a > 3:
    print('FAIL memory grows with use')
    sys.exit(1)
