# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The Windows proxy (here a test key): set, put back after a hard end, by
"restore", at sign-out, and left alone when somebody else changed it."""
import ctypes
import os
import signal
import subprocess
import time
from ctypes import wintypes

import lib

lib.reg_clear()
BEFORE = {'ProxyEnable': 0, 'ProxyServer': 'old.example:3128', 'AutoConfigURL': 'http://pac.example/p.pac'}
lib.reg_set('Internet', BEFORE)


def run(k, *args):
    return subprocess.run([str(lib.EXE), *args], env=k.env, creationflags=lib.FLAGS, capture_output=True, timeout=30).returncode


def on(k):
    k.post('connect', {})
    assert k.until('on'), k.state()


k = lib.Knet('browsers')
proxy = lib.free_port()
ours = f'127.0.0.1:{proxy}'
second = None
try:
    k.put('settings', {'check_address': False, 'proxy_port': proxy, 'mode': 'browsers'})
    on(k)
    now = lib.reg('Internet')
    lib.check(now['ProxyServer'] == ours and now['ProxyEnable'] == 1 and 'AutoConfigURL' not in now, 'set: enabled, ours, no automatic script', str(now))
    lib.check((k.dir / 'proxy.saved').read_text().startswith(ours + '\n'), 'what was there is on disk')

    # --- ended hard: the watcher puts it back ------------------------------------
    server_pid = lib.command_child(k.proc.pid, ' server ')
    watcher = lib.command_child(k.proc.pid, ' watch ')
    k.proc.kill()
    k.proc.wait(5)
    started = time.time()
    lib.check(lib.wait(lambda: lib.reg('Internet') == BEFORE, 10), f'after a hard end the watcher puts it back ({time.time() - started:.1f} s)', str(lib.reg('Internet')))
    lib.check(lib.wait(lambda: not lib.alive(watcher) and not lib.alive(server_pid), 10), 'watcher and practice server end too')
    lib.check(not lib.reg('RunOnce') and not (k.dir / 'proxy.saved').exists(), 'the RunOnce entry and the saved file are gone')

    # --- both ended hard: the next start, or "restore", puts it back ----------------
    for how in ('restore', 'next start'):
        k = lib.Knet('browsers', fresh=False)
        on(k)
        server_pid = lib.command_child(k.proc.pid, ' server ')
        watcher = lib.command_child(k.proc.pid, ' watch ')
        os.kill(watcher, signal.SIGTERM)
        k.proc.kill()
        k.proc.wait(5)
        time.sleep(1)
        lib.check(lib.reg('Internet').get('ProxyServer') == ours and lib.reg('RunOnce').get('knet-restore', '').endswith('knet.exe restore'), f'{how}: left behind, with the RunOnce entry', f'{lib.reg("Internet")} {lib.reg("RunOnce")}')
        if how == 'restore':
            lib.check(run(k, 'restore') == 0 and lib.reg('Internet') == BEFORE and not lib.reg('RunOnce'), '"knet restore" puts it back', str(lib.reg('Internet')))
        else:
            k = lib.Knet('browsers', fresh=False)
            lib.check(lib.reg('Internet') == BEFORE and not lib.reg('RunOnce') and k.state()['status'] == 'off', 'the next start puts it back', str(lib.reg('Internet')))
            k.stop()
    lib.check(run(k, 'restore') == 0 and lib.reg('Internet') == BEFORE, '"restore" with nothing to do changes nothing')

    # --- somebody else changed it -------------------------------------------------------
    k = lib.Knet('browsers', fresh=False)
    for change in ({'ProxyServer': 'work.example:8000'}, {'ProxyEnable': 0}):
        on(k)
        lib.reg_set('Internet', change)
        theirs = lib.reg('Internet')
        k.post('disconnect')
        time.sleep(1)
        lib.check(lib.reg('Internet') == theirs, f'changed meanwhile ({", ".join(change)}): theirs stays', str(lib.reg('Internet')))
        texts = [e['text'] for e in k.get('events?after=0')]
        lib.check(any('changed the Windows proxy' in t for t in texts), 'and an event says so', str(texts))
        lib.reg_clear()
        lib.reg_set('Internet', BEFORE)

    # --- sign-out ---------------------------------------------------------------------
    on(k)
    user = ctypes.WinDLL('user32')
    user.FindWindowExW.restype = wintypes.HWND
    mine, window = None, None
    while True:
        window = user.FindWindowExW(None, window, 'kryos-msgwin', None)
        if not window:
            break
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(wintypes.HWND(window), ctypes.byref(pid))
        if pid.value == k.proc.pid:
            mine = window
    lib.check(mine, 'the hidden window is there')
    lib.check(not user.IsWindowVisible(wintypes.HWND(mine)), 'and not visible')
    started = time.time()
    answer = user.SendMessageW(wintypes.HWND(mine), 0x11, 0, 0)  # WM_QUERYENDSESSION
    user.SendMessageW(wintypes.HWND(mine), 0x16, 1, 0)  # WM_ENDSESSION, TRUE: it really ends
    back = lib.wait(lambda: lib.reg('Internet') == BEFORE, 2, 0.02)
    lib.check(answer == 1 and back, f'sign-out puts the proxy back within 2 s ({time.time() - started:.2f} s)', f'{answer} {lib.reg("Internet")}')
    lib.check(k.until('off'), 'and knet is off')
    lib.check(k.stop() == 0, 'quit ends with 0')

    # --- connect on start, start with Windows ----------------------------------------
    k = lib.Knet('browsers', fresh=False)
    k.put('settings', {'start_with_windows': True, 'connect_on_start': True})
    run_key = lib.reg('Run').get('knet', '')
    lib.check(run_key.endswith('knet.exe" --background') or run_key.endswith('knet.exe --background'), 'start with Windows writes the Run entry', run_key)
    k.stop()
    k = lib.Knet('browsers', fresh=False, args=['--background'])
    lib.check(k.until('on'), 'connect on start', str(k.state()))
    k.put('settings', {'start_with_windows': False, 'connect_on_start': False})
    lib.check('knet' not in lib.reg('Run'), 'and removes it')
    k.stop()
    lib.check(lib.reg('Internet') == BEFORE, 'all back')
finally:
    k.stop()
    lib.reg_clear()
lib.done()
