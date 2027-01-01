# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The helper as a Windows service, without rights: what Windows is told (asked
back from Windows itself), who the service serves and who knet takes for the
service (attacked), and the service's loop run dry under a real knet.exe.

    sh test/service/build.sh; python test/app/build.py; python test/service/service_test.py

Installs nothing and changes nothing on this PC.
"""
import ctypes
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import sys
import time
import winreg
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'app'))
import lib  # noqa: E402
from lib import check  # noqa: E402

HARNESS = HERE / 'out' / 'servicetest.exe'
KNET = lib.EXE
FLAGS = lib.FLAGS

adv = ctypes.WinDLL('advapi32', use_last_error=True)
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
shell = ctypes.WinDLL('shell32', use_last_error=True)
k32.GetCurrentProcess.restype = wintypes.HANDLE
k32.LocalFree.argtypes = [ctypes.c_void_p]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


class SidAttr(ctypes.Structure):
    _fields_ = [('sid', ctypes.c_void_p), ('attributes', wintypes.DWORD)]


class Mapping(ctypes.Structure):
    _fields_ = [('read', wintypes.DWORD), ('write', wintypes.DWORD), ('execute', wintypes.DWORD), ('all', wintypes.DWORD)]


class Startup(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('r', ctypes.c_void_p), ('desktop', ctypes.c_void_p), ('title', ctypes.c_void_p),
                ('x', wintypes.DWORD * 8), ('show', wintypes.WORD), ('cb2', wintypes.WORD), ('r2', ctypes.c_void_p),
                ('in_', ctypes.c_void_p), ('out', ctypes.c_void_p), ('err', ctypes.c_void_p)]


class Process(ctypes.Structure):
    _fields_ = [('process', wintypes.HANDLE), ('thread', wintypes.HANDLE), ('pid', wintypes.DWORD), ('tid', wintypes.DWORD)]


def run(*args, exe=HARNESS, limit=60):
    r = subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, creationflags=FLAGS, timeout=limit)
    return r.returncode, r.stdout.strip()


def say(*args):
    return run(*args)[1]


def token(access):
    h = wintypes.HANDLE()
    assert adv.OpenProcessToken(wintypes.HANDLE(k32.GetCurrentProcess()), access, ctypes.byref(h)), ctypes.get_last_error()
    return h


def user_sid():
    """This user's SID, as Windows' own whoami says it."""
    out = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True, creationflags=FLAGS).stdout
    return out.strip().split(',')[1].strip('"')


def descriptor(sddl):
    sd = ctypes.c_void_p()
    ok = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None)
    return sd if ok else None


def granted(sd, tok):
    """What Windows itself lets this token do with a service that has sd."""
    dup = wintypes.HANDLE()
    assert adv.DuplicateTokenEx(tok, 0x02000000, None, 2, 2, ctypes.byref(dup)), ctypes.get_last_error()
    mapping = Mapping(0x2008D, 0x20002, 0x20170, 0xF01FF)
    privileges = ctypes.create_string_buffer(1000)
    size = wintypes.DWORD(1000)
    got = wintypes.DWORD()
    status = wintypes.BOOL()
    assert adv.AccessCheck(sd, dup, 0x02000000, ctypes.byref(mapping), privileges, ctypes.byref(size), ctypes.byref(got), ctypes.byref(status)), ctypes.get_last_error()
    k32.CloseHandle(dup)
    return got.value if status.value else 0


def without(sid_text):
    """This user's token with one SID switched off: somebody else, for Windows."""
    sid = ctypes.c_void_p()
    assert adv.ConvertStringSidToSidW(sid_text, ctypes.byref(sid))
    off = SidAttr(sid.value, 0)
    out = wintypes.HANDLE()
    assert adv.CreateRestrictedToken(token(0x000F01FF), 0, 1, ctypes.byref(off), 0, None, 0, None, ctypes.byref(out)), ctypes.get_last_error()
    return out


def low_token():
    """This user's token at low integrity, as a sandboxed program has it."""
    low = wintypes.HANDLE()
    assert adv.DuplicateTokenEx(token(0x000F01FF), 0x02000000, None, 2, 1, ctypes.byref(low)), ctypes.get_last_error()
    sid = ctypes.c_void_p()
    assert adv.ConvertStringSidToSidW('S-1-16-4096', ctypes.byref(sid))
    label = SidAttr(sid.value, 0x20)
    assert adv.SetTokenInformation(low, 25, ctypes.byref(label), ctypes.sizeof(label) + 12), ctypes.get_last_error()
    return low


def start_low(exe, args):
    """A process at low integrity. No rights needed: it is less than we are."""
    startup = Startup()
    startup.cb = ctypes.sizeof(startup)
    info = Process()
    line = ctypes.create_unicode_buffer(f'"{exe}" {args}')
    ok = adv.CreateProcessAsUserW(low_token(), str(exe), line, None, None, False, FLAGS, None, None, ctypes.byref(startup), ctypes.byref(info))
    assert ok, ctypes.get_last_error()
    return info


def sleeper(exe):
    p = subprocess.Popen([str(exe), 'sleep'], stdout=subprocess.PIPE, creationflags=FLAGS)
    assert p.stdout.readline().strip() == b'ready'
    return p


def serve(args, word=b''):
    """A program that squats the port: starts `knet.exe service-dry` towards
    itself. (exit code, what the service said to it)"""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]
    key = secrets.token_hex(32)
    p = subprocess.Popen([str(KNET), 'service-dry', args, str(port), key], stdout=subprocess.PIPE, creationflags=FLAGS)
    heard = b''
    try:
        c, _ = listener.accept()
        c.settimeout(10)
        while True:
            piece = c.recv(1000)
            if not piece:
                break
            heard += piece
            if word and b'\n' in heard:
                c.sendall(word)
        c.close()
    except OSError:
        pass
    listener.close()
    try:
        out = p.communicate(timeout=20)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    return p.returncode, heard, out.decode(errors='replace')


def facts(me):
    copy = 'C:\\Program Files\\knet\\knet.exe'
    f = dict(l.split(' ', 1) for l in say('facts', me, copy).splitlines())
    check(f['sid'] == me and say('whoami') == f'{me} 8192 false', 'the SID, integrity level and container flag knet reads are what Windows says', say('whoami'))

    sd = descriptor('O:SYG:SY' + f['sddl'])
    check(sd is not None, 'Windows takes the security descriptor', f['sddl'])
    mine = granted(sd, token(0x000F01FF))
    # query config 1, query status 4, start 0x10, interrogate 0x80, read 0x20000
    check(mine == 0x20095, 'the user may look at it and start it, and nothing else (not change, stop, delete or rewrite who may)', hex(mine))
    other = granted(sd, without(me))
    check(other == 0, 'somebody else may do nothing at all', hex(other))
    low = granted(sd, low_token())
    print(f'     (a low integrity program of the user gets {hex(low)} from Windows; the service itself refuses to serve it, below)')
    check(low & 0xD0062 == 0, 'and cannot change it', hex(low))
    back = ctypes.c_wchar_p()
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(back), None)
    check(back.value.count('(A;') == 3 and me in back.value and all(x not in back.value for x in (';WD)', ';AU)', ';BU)', ';IU)', ';SU)')), 'three entries, nobody broad', back.value)

    n = ctypes.c_int()
    shell.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.c_wchar_p)
    words = shell.CommandLineToArgvW(f['line'], ctypes.byref(n))
    check([words[i] for i in range(n.value)] == [copy, 'service', me], 'Windows reads the program line as: the protected copy, "service", the user', f['line'])

    names = f['privileges'].split()
    luid = (wintypes.DWORD * 2)()
    check(all(adv.LookupPrivilegeValueW(None, x, ctypes.byref(luid)) for x in names), 'Windows knows every privilege asked for', names)
    wanted = ''.join(x + '\0' for x in names) + '\0'
    check(bytes.fromhex(say('multi'))[:len(wanted) * 2] == wanted.encode('utf-16-le'), 'and gets them as a list of zero ended words', say('multi'))

    check(say('sidgood', me) == 'true', 'this user is a person')
    bad = ['S-1-5-18', 'S-1-5-32-544', 'S-1-1-0', 'S-1-5-21-1-2-3-1001)(A;;GA;;;WD', 'S-1-5-21-abc-1', 'S-1-5-21-', '', 'x' * 300]
    check([say('sidgood', s) for s in bad] == ['false'] * len(bad), 'system, groups and anything added to a SID are refused', [say('sidgood', s) for s in bad])

    plan = say('register', me)
    check(f['sddl'] in plan and me in plan.splitlines()[0] and 'demand own-process LocalSystem' in plan and plan.endswith('code 0'), 'registering, planned: demand start, own process, that list', plan)


def queries():
    """The structures read back from a service Windows has, against sc.exe."""
    got = dict(l.split(' ', 1) for l in say('query', 'Dnscache').splitlines())
    def sc(word):
        out = subprocess.run(['sc.exe', word, 'Dnscache'], capture_output=True, text=True, creationflags=FLAGS).stdout
        return {l.split(':', 1)[0].strip(): l.split(':', 1)[1].strip() for l in out.splitlines() if ':' in l}
    config, status = sc('qc'), sc('queryex')
    check(got.get('line') == config['BINARY_PATH_NAME'] and got['account'] == config['SERVICE_START_NAME'] and got['start'] == config['START_TYPE'].split()[0], 'a service\'s program line, account and start type read right', (got, config))
    check(got.get('pid') == status['PID'] and got['state'] == status['STATE'].split()[0], 'its state and process too', (got, status))


def who(me):
    """Who the service serves."""
    installed = subprocess.run(['sc.exe', 'query', 'knet'], capture_output=True, creationflags=FLAGS).returncode == 0
    mine = sleeper(HARNESS)
    check(say('program', mine.pid, me, HARNESS) == '=', 'the same program of the user: served', say('program', mine.pid, me, HARNESS))
    check(say('program', mine.pid, 'S-1-5-21-1-2-3-1001', HARNESS) == '=it runs as somebody else', 'another account: refused', say('program', mine.pid, 'S-1-5-21-1-2-3-1001', HARNESS))
    check(say('program', mine.pid, me, sys.executable) == '=it is not this version of knet', 'another program: refused')
    if not installed:
        check(say('ours', mine.pid) == '0 false', 'with no service, knet takes no process for it', say('ours', mine.pid))
    mine.kill()
    mine.wait()

    changed = HERE / 'out' / 'changed.exe'
    shutil.copy(HARNESS, changed)
    with open(changed, 'ab') as f:
        f.write(b'x')
    p = sleeper(changed)
    check(say('program', p.pid, me, HARNESS) == '=it is not this version of knet', 'a replaced knet.exe, one byte different: refused', say('program', p.pid, me, HARNESS))
    p.kill()
    p.wait()

    low = start_low(HARNESS, 'sleep')
    time.sleep(0.5)
    r = say('program', low.pid, me, HARNESS)
    check(r == '=it is a sandboxed or low integrity program', 'the same program at low integrity: refused', r)
    k32.TerminateProcess(low.process, 0)
    k32.CloseHandle(low.process)
    k32.CloseHandle(low.thread)

    for pid in (0, 4):
        check(say('program', pid, me, HARNESS) != '=', f'process {pid}: refused', say('program', pid, me, HARNESS))


def attacks(me):
    """The service's loop, run dry, against programs that are not knet."""
    code, heard, out = serve(me)
    check(code == 6 and heard == b'' and 'PLAN' not in out and 'it is not this version of knet' in out, 'a program that squats the port hears not a word and nothing is planned', (code, heard, out))
    code, heard, out = serve('S-1-5-21-1-2-3-1001', b'up local 443 1 1 1 0\n')
    check(code == 6 and heard == b'' and 'PLAN' not in out, 'the service of another account does not talk to us either', (code, heard, out))
    code, out = run('service-dry', me, 1, 'ab' * 32, exe=KNET)
    check(code == 4, 'nobody listening: it ends', (code, out))
    for args, what in ((('service-dry', me, 'x', 'ab' * 32), 'a port that is not a number'), (('service-dry', me, 80, 'short'), 'a short secret'),
                       (('service-dry', 'S-1-5-18', 80, 'ab' * 32), 'the system as the user'), (('service', me), 'the service started by hand'),
                       (('service', 'nobody'), 'a service with a bad SID'), (('service', me, 'extra'), 'one word too many')):
        started = time.time()
        code, out = run(*args, exe=KNET)
        check(code == 2 and 'PLAN' not in out and time.time() - started < 30, what + ': ends at once', (code, out))
    code, out = run('service-install', 'S-1-5-18', exe=KNET)
    check(code == 2, 'service-install refuses a SID that is not a person before anything else', (code, out))


def whole():
    """A real knet.exe in a test folder, the service's loop dry under it."""
    lib.reg_clear()
    k = lib.Knet('svc', env={'KNET_SERVICE_DRY': '1'})
    try:
        k.put('settings', {'check_address': False, 'proxy_port': lib.free_port(), 'try_first': False, 'mode': 'everything', 'laptop_addresses': 4})
        k.post('connect', {'server': 'laptop'})
        st = k.until('on', 30)
        check(st and st['protection']['helper'] == 'on', 'knet and the service\'s loop prove themselves to each other, and everything is on (planned)', k.state())
        kid = lib.command_child(k.proc.pid, 'service-dry')
        check(kid is not None, 'the helper is the service loop', lib.children(k.proc.pid))
        check(lib.wait(lambda: k.state()['address']['prefix'] == '2001:db8:1:1::', 10), 'and it takes the words: spare addresses', k.state()['address'])
        k.post('disconnect')
        check(k.until('off', 20), 'off again', k.state())
        check(k.stop() == 0 and lib.wait(lambda: not lib.alive(kid), 10), 'knet quits and the loop ends', kid)

        # what the page asks
        k = lib.Knet('svc-api')
        check(k.state()['service'] == 'none', 'no service: "none"', k.state().get('service'))
        (k.dir / 'service.refuse').write_text('')
        s, b = k.call('POST', 'service/install')
        check(s == 400 and b['error'] == 'You did not approve the Windows question, so nothing changed.' and k.state()['service'] == 'none', 'install refused at the Windows question', (s, b))
        (k.dir / 'service.refuse').unlink()
        check(k.post('service/install') == {'service': 'ready'} and k.state()['service'] == 'ready', 'install: "ready"', k.state()['service'])
        check(k.post('service/remove') == {'service': 'none'} and k.state()['service'] == 'none', 'remove: "none"', k.state()['service'])
        s, b = k.call('POST', 'service/install', {'path': 'C:\\x.exe'})
        check(s == 400 and k.state()['service'] == 'none', 'the call takes nothing from the page', (s, b))
        (k.dir / 'service.state').write_text('old')
        k.stop()
        k = lib.Knet('svc-api', fresh=False)
        check(k.state()['service'] == 'old', 'another version: "old"', k.state()['service'])
        check(k.post('service/install') == {'service': 'ready'}, 'and one approval repairs it')
    finally:
        k.stop()
        lib.reg_clear()


def opens(root, key):
    try:
        winreg.OpenKey(root, key).Close()
        return True
    except OSError as e:
        return False if e.winerror == 2 else f'refused ({e.winerror})'


def the_call(me):
    """The call holds the secret between knet and its service: who can read it."""
    key = lib.KEY + 'Service'
    lib.reg_clear()
    lib.reg_set('Service', {'pid': 7})
    # one that somebody made before, open to all
    lib.reg_set('Service\\Call', {'call': 'old'})
    check(say('call', key, 40000, 'ab' * 32) == 'true', 'a call is left')
    first = say('called', me, key)
    check(first.startswith('=40000 ' + 'ab' * 32 + ' ') and first[-1].isdigit(), 'the service reads it', first)
    whole_key = f'{me}\\{key}'
    with winreg.OpenKey(winreg.HKEY_USERS, whole_key + '\\Call') as k:
        sd = ctypes.create_string_buffer(2000)
        size = wintypes.DWORD(2000)
        # DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION
        assert adv.RegGetKeySecurity(wintypes.HANDLE(int(k)), 4 | 16, sd, ctypes.byref(size)) == 0
    text = ctypes.c_wchar_p()
    assert adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4 | 16, ctypes.byref(text), None)
    check(text.value.replace('NWNR', 'NRNW').replace('S:AI', 'S:') == f'D:P(A;;KA;;;SY)(A;;KA;;;{me})S:(ML;;NRNW;;;ME)', 'Windows and the user, nobody else, and nothing with low rights', text.value.replace(me, '<me>'))
    assert adv.ImpersonateLoggedOnUser(low_token()), ctypes.get_last_error()
    try:
        beside, inside = opens(winreg.HKEY_USERS, whole_key), opens(winreg.HKEY_USERS, whole_key + '\\Call')
    finally:
        assert adv.RevertToSelf()
    check(beside is True and inside == 'refused (5)', 'a program with low rights reads what is beside it, not the call', (beside, inside))
    say('call', key, 40001, 'cd' * 32)
    check(say('called', me, key).startswith('=40001 ' + 'cd' * 32 + ' '), 'the next call takes its place')
    say('uncall', key)
    check(opens(winreg.HKEY_USERS, whole_key + '\\Call') is False and lib.reg('Service') == {'pid': 7}, 'taken away, and only that')
    say('uncall', key)
    check(say('called', me, key) == '=', 'no call, nothing to read')
    lib.reg_clear()


def ended_hard():
    """knet is ended hard while the kill switch is on. The service goes on blocking as
    the process it is (Windows ends one that says "stopped" after 20 seconds, and the
    block with it), and the next knet takes the same process over."""
    everything = {'check_address': False, 'try_first': False, 'mode': 'everything', 'laptop_addresses': 0}
    env = {'KNET_SERVICE_DRY': '1'}

    def on(name):
        k = lib.Knet(name, env=env)
        k.put('settings', {**everything, 'proxy_port': lib.free_port()})
        k.post('connect', {'server': 'laptop'})
        check(k.until('on', 30), 'on through the service', k.state())
        return k, lib.command_child(k.proc.pid, 'service-dry')

    def hard(k):
        k.proc.kill()
        k.proc.wait()
        (k.dir / 'leftover').write_text('')  # the adapter is still there

    lib.reg_clear()
    k = None
    try:
        k, service = on('svc-hard')
        hard(k)
        time.sleep(3)
        check(lib.alive(service), 'knet ended hard: the service goes on')
        k = lib.Knet('svc-hard', env=env, fresh=False)
        st = k.until('blocked', 10) or k.state()
        check(st['status'] == 'blocked' and st['protection']['leftover'], 'the next knet says that the internet is blocked', st)
        check(lib.alive(service), 'and has not ended it by looking')
        k.post('connect')
        st = k.until('on', 30) or k.state()
        check(st['status'] == 'on' and not st['protection']['leftover'] and st['protection']['helper'] == 'on', 'turned on again', st)
        check(lib.alive(service) and lib.command_child(k.proc.pid, 'service-dry') is None, 'by the same process: no second one was started')
        check(not opens(winreg.HKEY_CURRENT_USER, lib.KEY + 'Service\\Call'), 'nothing is left of the call in the registry')
        hard(k)
        k = lib.Knet('svc-hard', env=env, fresh=False)
        check(k.until('blocked', 10), 'ended hard again: blocked again', k.state())
        k.post('restore')
        (k.dir / 'leftover').unlink()
        check(k.until('off', 20) and not k.state()['protection']['leftover'], 'restored through knet', k.state())
        check(k.stop() == 0 and lib.wait(lambda: not lib.alive(service), 15), 'and the service ends with knet')
        k = lib.Knet('svc-hard', env=env, fresh=False)
        k.post('connect')
        check(k.until('on', 30) and lib.command_child(k.proc.pid, 'service-dry') not in (None, service), 'the next one is started anew', k.state())
        k.post('disconnect')
        check(k.until('off', 20), 'off', k.state())
        k.stop()

        # called by a program that is not knet: it goes on blocking and says nothing
        k, service = on('svc-call')
        hard(k)
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(4)
        listener.settimeout(4)
        port = listener.getsockname()[1]
        for text in (f'{port} {"ab" * 32} 1', f'{port} {"ab" * 32} 2'):
            lib.reg_set('Service\\Call', {'call': text})
            heard = b'nobody came'
            try:
                c, _ = listener.accept()
                c.settimeout(4)
                heard = c.recv(100)
                c.close()
            except ConnectionResetError:
                heard = b''
            except OSError:
                pass
            check(heard == b'', 'a call to a program that is not knet: looked at, and not a word said', heard)

        def came():
            try:
                listener.accept()[0].close()
                return True
            except OSError:
                return False
        check(not came(), 'the same call is tried once')
        for text in ('', 'x', f'{port}', f'{port} short 3', f'0 {"ab" * 32} 4', f'{port} {"ab" * 32} 5 6', 'a' * 4000):
            lib.reg_set('Service\\Call', {'call': text})
            time.sleep(0.6)
        check(not came(), 'what is no call is left alone')
        listener.close()
        check(lib.alive(service), 'and it still blocks')
        k = lib.Knet('svc-call', env=env, fresh=False)
        k.post('connect')
        check(k.until('on', 30) and lib.alive(service), 'the right one is still served after that', k.state())
        k.post('disconnect')
        k.until('off', 20)
        check(k.stop() == 0 and lib.wait(lambda: not lib.alive(service), 15), 'and it ends with knet')
    finally:
        if k:
            k.stop()
        lib.reg_clear()


def main():
    me = user_sid()
    facts(me)
    queries()
    who(me)
    attacks(me)
    the_call(me)
    whole()
    ended_hard()
    lib.done()


main()
