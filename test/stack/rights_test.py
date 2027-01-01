# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""R13: what is left of the packet process's rights. A running pump.exe (the
--udp device, no rights on this PC) is looked at from outside; probe.exe
makes the same two calls and then tries things from inside."""
import ctypes, os, shutil, socket, subprocess, sys, time
from ctypes import wintypes

here = os.path.dirname(os.path.abspath(__file__))
NO_WINDOW = 0x08000000
sys.path.append(os.path.join(here, '..'))
from beside import free_port
failed = []

def check(ok, what, got=''):
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok else f'  got: {got!r}'), flush=True)
    if not ok:
        failed.append(what)

k = ctypes.WinDLL('kernel32', use_last_error=True)
a = ctypes.WinDLL('advapi32', use_last_error=True)
k.OpenProcess.restype = wintypes.HANDLE
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.GetProcessMitigationPolicy.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
a.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
a.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]

def rights(pid):
    """(privileges, integrity level, child processes forbidden) of a process."""
    h = k.OpenProcess(0x1000, False, pid)
    token = wintypes.HANDLE()
    assert a.OpenProcessToken(h, 8, ctypes.byref(token)), ctypes.get_last_error()
    buf = ctypes.create_string_buffer(4096)
    n = wintypes.DWORD()
    assert a.GetTokenInformation(token, 3, buf, 4096, ctypes.byref(n))
    privileges = int.from_bytes(buf.raw[:4], 'little')
    assert a.GetTokenInformation(token, 25, buf, 4096, ctypes.byref(n))
    # the label's SID ends the block; its last number is the level
    level = int.from_bytes(buf.raw[n.value - 4:n.value], 'little')
    policy = wintypes.DWORD()
    k.GetProcessMitigationPolicy(h, 13, ctypes.byref(policy), 4)
    k.CloseHandle(token)
    k.CloseHandle(h)
    return privileges, level, bool(policy.value & 1)

p = subprocess.Popen([os.path.join(here, 'pump.exe'), '1', '00' * 32, '--udp', str(free_port(kind=socket.SOCK_DGRAM)), str(free_port(kind=socket.SOCK_DGRAM))],
                     stdout=subprocess.PIPE, text=True, creationflags=NO_WINDOW)
try:
    time.sleep(1)
    check(p.poll() is None, 'the packet process runs', p.poll())
    privileges, level, no_children = rights(p.pid)
    check(privileges == 0, 'no privileges left', privileges)
    check(level == 0x1000, 'low integrity', hex(level))
    check(no_children, 'starting other programs is forbidden')
finally:
    p.kill()
    said = p.communicate()[0]
check('Could not' not in said, 'no step failed', said)

probe = os.path.join(here, 'probe.exe')
if not os.path.exists(probe):
    check(False, 'probe.exe was built')
else:
    out = os.path.join(here, 'out')
    os.makedirs(out, exist_ok=True)
    folder = os.path.join(out, 'probe')
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    shutil.copy(probe, folder)
    # any harmless library under a name System32 does not have
    shutil.copy(os.path.join(os.environ['SystemRoot'], 'System32', 'version.dll'), os.path.join(folder, 'planted.dll'))
    r = subprocess.run([os.path.join(folder, 'probe.exe'), 'planted.dll'], capture_output=True, text=True, timeout=30,
                       creationflags=NO_WINDOW).stdout.split('\n')
    check('child true false' in r, 'a child process could be started before and not after', r)
    check('planted true false' in r, 'a library beside the program is not loaded any more', r)
    check('system true' in r, 'a system library still loads', r)
    check('socket true' in r, 'sockets still work', r)

print('ALL PASSED' if not failed else f'{len(failed)} FAILED')
sys.exit(1 if failed else 0)
