# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The first real run of knet's Windows service.

    python -u test/live/service_live.py [--exe <knet.exe>] [--keep] [--dry]

Run it in a PowerShell window of the PC's own user, without administrator
rights, with knet closed. Windows asks once to install the service; everything
after that must happen without a question; at the end it asks once more to
remove the service (--keep leaves it, then nothing more is asked).

One stage ends knet hard while the kill switch holds: the internet is blocked
for under a minute and a box appears. CLICK NO in that box; the script then
starts knet again, which takes over. If the script stops there, click Yes in the
box (or restart the PC) to get the normal connection back.

--dry changes nothing and asks nothing: the service's loop runs dry under a test
knet and Windows' service manager is not asked. Only the script itself is tried.

Data goes to a folder of its own (KNET_TEST). No address or name is printed."""
import argparse
import ctypes
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import time
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'app'))
import lib  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=str(ROOT / 'dist' / 'knet' / 'knet.exe'))
ap.add_argument('--keep', action='store_true')
ap.add_argument('--dry', action='store_true')
a = ap.parse_args()

lib.EXE = pathlib.Path(a.exe)
lib.BUILD = HERE / 'build'
lib.BUILD.mkdir(exist_ok=True)
check = lib.check
ENV = {'KNET_SERVICE_DRY': '1'} if a.dry else {'KNET_LIVE': '1'}
FOLDER = 'svc-live'


def say(*words):
    print('    ', *words, flush=True)


def run(*command):
    r = subprocess.run(command, capture_output=True, text=True, errors='replace', creationflags=lib.FLAGS, timeout=60)
    return r.returncode, r.stdout.strip()


def sc(word, *more):
    """sc.exe's answer as a dict of its "NAME : value" lines, and the text."""
    code, out = run('sc.exe', word, 'knet', *more)
    fields = {l.split(':', 1)[0].strip(): l.split(':', 1)[1].strip() for l in out.splitlines() if ':' in l}
    return code, fields, out


def service_state():
    """1 stopped, 4 running, 0 no such service."""
    code, f, _ = sc('queryex')
    return int(f['STATE'].split()[0]) if code == 0 else 0


def asked_windows():
    """True while a UAC question is on the screen."""
    return 'consent.exe' in run('tasklist', '/NH', '/FI', 'IMAGENAME eq consent.exe')[1]


def quietly(what, seconds):
    """Waits for what(), watching that Windows asks nothing meanwhile."""
    asked = []
    until = time.time() + seconds
    while True:
        if not a.dry and asked_windows():
            asked.append(1)
        r = what()
        if r or time.time() > until:
            return r, not asked
        time.sleep(0.2)


def made_addresses():
    """IPv6 addresses that were put on an adapter by hand."""
    out = run('powershell', '-NoProfile', '-Command',
              "Get-NetIPAddress -AddressFamily IPv6 -PrefixOrigin Manual -ErrorAction SilentlyContinue | ? { $_.InterfaceAlias -ne 'knet' } | % IPAddress")[1]
    return set(out.split())


def adapter_there():
    return run('powershell', '-NoProfile', '-Command', "[bool](Get-NetAdapter -Name knet -ErrorAction SilentlyContinue)")[1] == 'True'


def online():
    return run('curl', '-s', '-m', '8', 'https://1.1.1.1/cdn-cgi/trace')[0] == 0


def start(fresh=True):
    k = lib.Knet(FOLDER, env=ENV, fresh=fresh)
    if fresh:
        k.put('settings', {'check_address': False, 'proxy_port': lib.free_port(), 'try_first': True, 'mode': 'everything', 'kill_switch': True})
    return k


def turn_on(k, what):
    started = time.time()
    k.post('connect', {'server': 'laptop'})
    st, quiet = quietly(lambda: (s := k.state())['status'] == 'on' and s, 40)
    check(st and st['protection']['helper'] == 'on', f'{what}: on ({time.time() - started:.1f} s)', k.state())
    check(quiet, f'{what}: Windows asked nothing')
    return st


# --- what Windows says about the service -------------------------------------

def registration():
    code, config, text = sc('qc')
    copy = os.path.join(os.environ['ProgramFiles'], 'knet', 'knet.exe')
    mine = run('whoami', '/user', '/fo', 'csv', '/nh')[1].split(',')[1].strip('"')
    check(code == 0 and config['BINARY_PATH_NAME'] == f'"{copy}" service {mine}', 'the program line: the protected copy and this user', text.replace(mine, '<sid>'))
    check(config.get('START_TYPE', '').startswith('3') and config.get('TYPE', '').startswith('10') and config.get('SERVICE_START_NAME') == 'LocalSystem', 'demand start, own process, LocalSystem', config)
    privileges = sc('qprivs')[2]
    listed = sorted(w for w in privileges.split() if w.startswith('Se') and w.endswith('Privilege'))
    check(listed == ['SeChangeNotifyPrivilege', 'SeImpersonatePrivilege', 'SeLoadDriverPrivilege'], 'only the three privileges', listed)
    check('UNRESTRICTED' in sc('qsidtype')[2], 'service SID unrestricted')

    sddl = sc('sdshow')[2].strip()
    entries = [e.rstrip(')') for e in sddl.split('(')[1:]]
    who = sorted(e.split(';')[-1] for e in entries)
    check(len(entries) == 3 and who == sorted(['BA', 'SY', mine]), 'three entries: administrators, Windows, this user', sddl.replace(mine, '<sid>'))
    own = next((e.split(';')[2] for e in entries if e.endswith(mine)), '')
    rights = {own[i:i + 2] for i in range(0, len(own), 2)}
    check(rights == {'CC', 'LC', 'RP', 'LO', 'RC'}, 'this user: look and start, nothing else', own)

    # what Windows really lets this user open it for. Nothing is changed by asking.
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    adv.OpenSCManagerW.restype = adv.OpenServiceW.restype = wintypes.HANDLE
    adv.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    scm = adv.OpenSCManagerW(None, None, 1)

    def may(access):
        h = adv.OpenServiceW(scm, 'knet', access)
        if h:
            adv.CloseServiceHandle(h)
        return bool(h)

    check(may(0x10), 'this user may start it')
    refused = [n for n, x in (('change', 2), ('stop', 0x20), ('pause', 0x40), ('delete', 0x10000), ('rewrite the list', 0x40000), ('take ownership', 0x80000)) if may(x)]
    check(not refused, 'and may not change, stop, pause, delete or take it', refused)
    adv.CloseServiceHandle(scm)

    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    folder = os.path.dirname(copy)
    writable = []
    for path, flags in ((folder, 0x02000000), (copy, 0), (os.path.join(folder, 'wintun.dll'), 0)):
        # GENERIC_WRITE on what exists: opened and closed, never written
        h = k32.CreateFileW(path, 0x40000000, 7, None, 3, flags, None)
        if h and h != wintypes.HANDLE(-1).value:
            k32.CloseHandle(h)
            writable.append(path)
    check(not writable, 'nothing of the protected part can be opened for writing', writable)


def stranger():
    """The real service started by this user, but towards a program that is not knet."""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(20)
    code, _ = run('sc.exe', 'start', 'knet', str(listener.getsockname()[1]), secrets.token_hex(32))
    heard = None
    try:
        c, _ = listener.accept()
        c.settimeout(10)
        heard = c.recv(100)
        c.close()
    except OSError:
        pass
    listener.close()
    check(code == 0 and heard == b'', 'started towards another program, the service says not a word to it', (code, heard))
    check(lib.wait(lambda: service_state() == 1, 15), 'and stops again')
    check(not adapter_there(), 'nothing was set up')


# --- the stages --------------------------------------------------------------

def main():
    if not a.dry:
        if ctypes.windll.shell32.IsUserAnAdmin():
            raise SystemExit('Run this without administrator rights.')
        if service_state() != 0:
            raise SystemExit('There is a service named knet already. Remove it first.')
        if adapter_there():
            raise SystemExit('A knet adapter is there already. Turn knet off first.')
        check(online(), 'online before')
    before = set() if a.dry else made_addresses()
    k = start()
    installed = False
    try:
        check(k.state()['service'] == 'none', 'no service yet', k.state()['service'])
        if not a.dry:
            say('Windows asks now. Click Yes.')
        r = k.call('POST', 'service/install', limit=320)[1]
        installed = True
        check(r == {'service': 'ready'} and k.state()['service'] == 'ready', 'installed with one approval: "ready"', r)
        if not a.dry:
            check(service_state() == 1, 'installed, not started: it starts on demand')
            registration()
            stranger()

        turn_on(k, 'first time')
        k.post('keep')
        if not a.dry:
            check(service_state() == 4, 'the service runs', service_state())
            pid = int(sc('queryex')[1]['PID'])
            check(pid not in [p for p, _ in lib.children(k.proc.pid)], 'and is not a child of knet')
            check(adapter_there(), 'the knet adapter was made with these privileges')
            check(online(), 'online through knet')
        k.put('settings', {'laptop_addresses': 4})
        check(lib.wait(lambda: k.state()['address']['prefix'] != '', 15), 'spare addresses held', k.state()['address'])
        if not a.dry:
            check(lib.wait(lambda: len(made_addresses() - before) >= 4, 10), 'four on the network', len(made_addresses() - before))
        started = time.time()
        k.post('disconnect')
        check(k.until('off', 20), 'off', k.state())
        if not a.dry:
            check(lib.wait(lambda: not (made_addresses() - before), 6), f'off removes the spare addresses at once ({time.time() - started:.1f} s)', len(made_addresses() - before))
            check(not adapter_there() and online(), 'the normal connection is back')

        # quit and start again: no restart of the PC, no question
        check(k.stop() == 0, 'knet quits')
        if not a.dry:
            check(lib.wait(lambda: service_state() == 1, 15), 'and the service stops with it', service_state())
        k = start(fresh=False)
        check(k.state()['service'] == 'ready', 'started again: still "ready"', k.state()['service'])
        turn_on(k, 'second time')
        k.post('keep')

        if not a.dry:
            # ended hard with the kill switch: the service goes on blocking,
            # and the next knet starts a new one that takes over
            old = int(sc('queryex')[1]['PID'])
            say('knet is ended now. A box appears: CLICK NO.')
            k.proc.kill()
            k.proc.wait(10)
            check(lib.wait(lambda: service_state() == 1, 15), 'for Windows the service has stopped', service_state())
            check(lib.alive(old), 'while its process goes on')
            check(adapter_there() and not online(), 'and blocks')
            k = start(fresh=False)
            check(k.until('blocked', 15) and k.state()['protection']['leftover'], 'the next knet finds it', k.state())
            turn_on(k, 'taking over')
            k.post('keep')
            check(lib.wait(lambda: not lib.alive(old), 20), 'the old process is gone')
            check(int(sc('queryex')[1]['PID']) != old and online(), 'a new one carries the PC')
        k.post('disconnect')
        check(k.until('off', 20), 'off', k.state())

        if not a.keep:
            if not a.dry:
                say('Windows asks once more, to remove the service. Click Yes.')
            r = k.call('POST', 'service/remove', limit=320)[1]
            installed = False
            check(r == {'service': 'none'}, 'removed with one approval', r)
            if not a.dry:
                check(lib.wait(lambda: service_state() == 0, 15), 'Windows knows no service knet any more', service_state())
    finally:
        k.stop()
        if not a.dry:
            if installed and not a.keep:
                say('The service is still installed. "Uninstall knet", or knet\'s own remove, takes it away.')
            say('The protected copy in Program Files and the firewall rule stay until knet is uninstalled.')
            say('Online at the end:', online(), ' adapter left:', adapter_there())
    lib.done()


main()
