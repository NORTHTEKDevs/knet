# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Start knet in test mode and talk to it. Everything started here is ended here."""
import ctypes
import http.client
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
import time
import winreg
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.append(str(HERE.parent))
from beside import SoakLock, free_port, time_waits

BUILD = HERE / 'build'
# KNET_EXE: another program, to see what a test says about it
EXE = pathlib.Path(os.environ.get('KNET_EXE') or BUILD / 'knet.exe')
FLAGS = subprocess.CREATE_NO_WINDOW
FAILED = []
# Every checkout has its own registry branch, so that two of them can test at once; with
# KNET_TEST_KEY in the environment every test may have one.
KEY_NAME = os.environ.get('KNET_TEST_KEY') or ('app' if ROOT.name == 'knet' else ''.join(c for c in ROOT.name if c.isalnum() or c == '-')[:40])
KEY = 'Software\\knet-test\\' + KEY_NAME + '\\'


def check(ok, what, more=''):
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok or not more else f'  [{more}]'), flush=True)
    if not ok:
        FAILED.append(what)
    return ok


def done():
    print(f'{len(FAILED)} failed', flush=True)
    raise SystemExit(1 if FAILED else 0)


def with_env(**more):
    env = os.environ.copy()
    env['KNET_TEST_KEY'] = KEY_NAME
    env.update(more)
    return env


def listening(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(('127.0.0.1', port)) == 0


def busy():
    """0 on a calm PC. On a busy one how many times longer than usual a small
    program takes, at most 8: nothing that starts programs can be on time then."""
    t = time.perf_counter()
    subprocess.run([os.environ['ComSpec'], '/d', '/c', 'exit'], creationflags=FLAGS)
    times = (time.perf_counter() - t) / 0.05
    return 0 if times < 4 else min(times, 8)


def within(took, limit):
    """Quick enough? On a busy PC it may take that much longer."""
    return took <= limit or took <= limit * busy()


def wait(what, seconds=10, step=0.05):
    """What it says as soon as that is true, or after so many seconds; on a busy
    PC it gets longer."""
    until, more = time.time() + seconds, True
    while True:
        r = what()
        if r:
            return r
        if time.time() > until:
            until += seconds * busy() if more else 0
            if time.time() > until or not more:
                return r
            more = False
        time.sleep(step)


class Entry(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('usage', wintypes.DWORD), ('pid', wintypes.DWORD), ('heap', ctypes.c_size_t), ('module', wintypes.DWORD),
                ('threads', wintypes.DWORD), ('parent', wintypes.DWORD), ('pri', wintypes.LONG), ('flags', wintypes.DWORD), ('name', ctypes.c_wchar * 260)]


def born(pid):
    """When this process began, 0 when Windows does not say."""
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k.OpenProcess(0x1000, False, pid))
    if not h:
        return 0
    t = [ctypes.c_ulonglong() for _ in range(4)]
    k.GetProcessTimes(h, *[ctypes.byref(x) for x in t])
    k.CloseHandle(h)
    return t[0].value


def children(pid):
    """(pid, program name) of the live processes under pid. Windows gives a number out again: whoever
    began before its parent belongs to one that had this number earlier."""
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = wintypes.HANDLE(k.CreateToolhelp32Snapshot(2, 0))
    e = Entry()
    e.size = ctypes.sizeof(e)
    rows = []
    ok = k.Process32FirstW(snap, ctypes.byref(e))
    while ok:
        rows.append((e.pid, e.parent, e.name))
        ok = k.Process32NextW(snap, ctypes.byref(e))
    k.CloseHandle(snap)
    found, todo = [], [pid]
    while todo:
        p = todo.pop()
        for child, parent, name in rows:
            if parent == p and child != p and name.lower() != 'conhost.exe' and born(child) >= born(p):
                found.append((child, name))
                todo.append(child)
    return found


def command_child(pid, word):
    """The child of pid whose command line holds word, or None."""
    kids = [p for p, _ in children(pid)]
    if not kids:
        return None
    # the command lines of other programs on the PC can hold any letters
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          '[Console]::OutputEncoding = [Text.Encoding]::UTF8; '
                          'Get-CimInstance Win32_Process | Select ProcessId,CommandLine | ConvertTo-Json -Compress'],
                         capture_output=True, creationflags=FLAGS).stdout
    for r in json.loads(out.decode('utf-8', 'replace') or '[]'):
        if r['ProcessId'] in kids and word in (r['CommandLine'] or ''):
            return r['ProcessId']
    return None


def only_watcher(k):
    """While the switch is on, and during a pause, a second knet.exe looks whether this one
    is ended hard: it puts the Windows proxy back and takes the status file away. Is it the
    only child?"""
    kids = children(k.proc.pid)
    return len(kids) == 1 and command_child(k.proc.pid, ' watch ') == kids[0][0]


class Left:
    """Processes that are about to be left alone: how each of them ends."""

    def __init__(self, pids):
        self.k = ctypes.WinDLL('kernel32')
        self.k.OpenProcess.restype = wintypes.HANDLE
        self.handles = {p: wintypes.HANDLE(self.k.OpenProcess(0x101000, False, p)) for p in pids}

    def codes(self, seconds):
        """{pid: exit code}, 'runs' for one that is still there after that time."""
        end, out = time.time() + seconds, {}
        for p, h in self.handles.items():
            code = wintypes.DWORD()
            gone = self.k.WaitForSingleObject(h, max(0, int((end - time.time()) * 1000))) == 0
            self.k.GetExitCodeProcess(h, ctypes.byref(code))
            out[p] = (code.value if code.value < 1000 else hex(code.value)) if gone else 'runs'
            self.k.CloseHandle(h)
        return out


def alive(pid):
    k = ctypes.WinDLL('kernel32')
    k.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k.OpenProcess(0x100000, False, pid))
    if not h:
        return False
    running = k.WaitForSingleObject(h, 0) != 0
    k.CloseHandle(h)
    return running


class Knet:
    """A new knet starts with this PC as the server, for the many tests that are
    about something else. server=None: as it comes, with the free servers, and with the
    real lists of them unless the test makes a folder "free". yes=False: the user has
    not said yes to Riseup, who runs them; everybody else did that on another day."""

    def __init__(self, name, args=(), env=None, fresh=True, config=None, settings=None, files=None, server='laptop', yes=True):
        self.dir = BUILD / name
        if fresh:
            shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True, exist_ok=True)
        if server is not None:
            # an empty folder: the real lists of free servers are never fetched
            (self.dir / 'free').mkdir(exist_ok=True)
        if config is not None:
            (self.dir / 'config.json').write_bytes(config)
        for file, text in (files or {}).items():
            (self.dir / file).write_text(text)
        (self.dir / 'url.txt').unlink(missing_ok=True)
        yes = yes and not (self.dir / 'config.json').exists()
        self.env = with_env(KNET_TEST=str(self.dir), **(env or {}))
        self.proc = subprocess.Popen([str(EXE), *args], env=self.env, creationflags=FLAGS,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.key = ''
        self.local = threading.local()
        try:
            if not wait(lambda: (self.dir / 'url.txt').exists() or self.proc.poll() is not None, 15):
                raise RuntimeError('no url.txt')
            if self.proc.poll() is not None:
                raise RuntimeError(f'knet ended at once: {self.proc.returncode} {self.proc.stdout.read()}')
            self.sign_in()
            if server and fresh and config is None:
                self.put('settings', {'server': server})
            if yes:
                self.put('settings', {'riseup': True})
            if settings is not None:
                self.put('settings', settings)
        except BaseException:
            # nobody else knows of it, and the next one in this folder would not start
            self.proc.kill()
            raise

    def url(self):
        def read():
            try:
                return (self.dir / 'url.txt').read_text().strip()
            except OSError:
                return ''  # knet is writing it
        return wait(read, 5)

    def sign_in(self):
        url = self.url()
        self.port = int(url.split(':')[2].split('/')[0])
        if '#k=' in url:  # its window has the code
            self.key = url.split('#k=')[1]
            return
        status, body = self.raw('POST', '/api/hello', json.dumps({'code': url.split('#c=')[1]}))
        if status != 200:
            raise RuntimeError(f'hello {status} {body}')
        self.key = body['key']

    def raw(self, method, path, body=None, headers=None, limit=40):
        # one kept connection per thread: thousands of new ones would use up
        # the ports of the whole PC for two minutes
        h = {'X-Knet-Key': self.key}
        h.update(headers or {})
        for again in (False, True):
            c = getattr(self.local, 'c', None)
            kept = c is not None and c.port == self.port
            if not kept:
                c = self.local.c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=limit)
            try:
                c.request(method, path, body=body, headers=h)
                r = c.getresponse()
                data = r.read()
                break
            except (ConnectionError, http.client.HTTPException, OSError):
                c.close()
                self.local.c = None
                if again or not kept:
                    raise
        try:
            return r.status, json.loads(data)
        except ValueError:
            return r.status, data

    def call(self, method, path, body=None, **kw):
        return self.raw(method, '/api/' + path, None if body is None else json.dumps(body), **kw)

    def get(self, path):
        s, b = self.call('GET', path)
        assert s == 200, (path, s, b)
        return b

    def post(self, path, body=None):
        s, b = self.call('POST', path, body)
        assert s == 200, (path, s, b)
        return b

    def put(self, path, body):
        s, b = self.call('PUT', path, body)
        assert s == 200, (path, s, b)
        return b

    def state(self):
        return self.get('state')

    def until(self, status, seconds=15):
        return wait(lambda: (st := self.state())['status'] == status and st, seconds)

    def stop(self):
        if self.proc.poll() is None:
            left = Left([p for p, _ in children(self.proc.pid)])
            try:
                self.call('POST', 'quit', limit=5)
                self.proc.wait(25)
            except Exception:
                self.proc.kill()
                self.proc.wait(5)
            # a crash of one of its other processes would go unnoticed: the program itself quits as it should
            crashed = {p: c for p, c in left.codes(5).items() if str(c).startswith('0x')}
            if crashed:
                check(False, 'one of its processes crashed', crashed)
        return self.proc.returncode


def setup_code(folder, port, prefix=None):
    folder.mkdir(parents=True, exist_ok=True)
    args = [str(EXE), 'setup', '--dir', str(folder), '--host', '127.0.0.1', '--port', str(port)]
    if prefix:
        args += ['--prefix', prefix]
    out = subprocess.run(args, env=with_env(KNET_TEST=str(folder)), capture_output=True, text=True, creationflags=FLAGS, timeout=30)
    return out.stdout.strip().splitlines()[-1]


class Server:
    """A practice server started by the test itself, plus its pairing code."""

    def __init__(self, name, fresh=True, port=None, prefix=None):
        self.folder, self.port, self.proc = BUILD / name, port or free_port(), None
        if fresh:
            shutil.rmtree(self.folder, ignore_errors=True)
        self.code = setup_code(self.folder, self.port, prefix)
        self.start()

    def start(self):
        # a second one on the same port would leave the first one running
        if self.proc and self.proc.poll() is None:
            return
        self.proc = subprocess.Popen([str(EXE), 'server', '--dir', str(self.folder), '--practice', '--port', str(self.port)],
                                     creationflags=FLAGS, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert wait(lambda: listening(self.port), 10), 'server does not listen'

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(5)


def reg(path):
    """The values under HKCU\\Software\\knet-test\\app\\<path>."""
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY + path) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                n, v, _ = winreg.EnumValue(k, i)
                out[n] = v
    except OSError:
        pass
    return out


def reg_set(path, values):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY + path) as k:
        for n, v in values.items():
            winreg.SetValueEx(k, n, 0, winreg.REG_DWORD if isinstance(v, int) else winreg.REG_SZ, v)


def reg_clear():
    for sub in ('Internet', 'Run', 'RunOnce', 'Service\\Call', 'Service'):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, KEY + sub)
        except OSError:
            pass


# --- the stand-in for the helper ----------------------------------------------

def fake_helper():
    """The KNET_HELPER to give a Knet."""
    import sys
    BUILD.mkdir(exist_ok=True)
    bat, words = BUILD / 'fake_helper.bat', f'@"{sys.executable}" -I "{HERE / "fake_helper.py"}" %*\n'
    if not bat.exists() or bat.read_text() != words:  # another test may be running it
        bat.write_text(words)
    return str(bat)


def tell(k, word, file='helper.mode'):
    """How the stand-in behaves from now on. It may be reading the file."""
    for again in range(50):
        try:
            (k.dir / file).write_text(word)
            return
        except OSError:
            time.sleep(0.02)


def helper_log(k):
    p = k.dir / 'helper.log'
    return p.read_text(encoding='utf-8') if p.exists() else ''


def heard(k, word):
    return [l for l in helper_log(k).splitlines() if l.startswith('heard ' + word)]


def carried(k):
    """True while the stand-in was told up and not down since."""
    on = False
    for line in helper_log(k).splitlines():
        if line.startswith('heard up '):
            on = True
        elif line in ('heard down', 'heard bye', 'trial over') or line.startswith('started'):
            on = False
    return on


def suspend(pid, stop=True):
    """Freezes a process of this test, or lets it go on."""
    k = ctypes.WinDLL('kernel32')
    k.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k.OpenProcess(0x800, False, pid))
    n = ctypes.WinDLL('ntdll')
    (n.NtSuspendProcess if stop else n.NtResumeProcess)(h)
    k.CloseHandle(h)


# --- pause, networks and the status file --------------------------------------

def skip(k, seconds):
    """The pause clock of this knet is that much further on."""
    tell(k, str(int(seconds * 1000)), 'pause.skip')


def network(k, *lines):
    """The networks knet is told it is on: "<adapter> <wifi|cable> <mac> [name]",
    the first one carries the traffic. No lines: no network."""
    tell(k, '\n'.join(lines), 'network')


def read_whole(path):
    """A file that knet replaces while it is read: for a moment Windows lets nobody at it."""
    for _ in range(100):
        try:
            return path.read_bytes()
        except PermissionError:
            time.sleep(0.02)
    return path.read_bytes()


def status_file(k):
    """What knet wrote for the desktop bar, None when there is no file."""
    for again in range(20):
        try:
            return json.loads((k.dir / 'status.json').read_text(encoding='utf-8'))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            time.sleep(0.02)


def texts(k):
    return [e['text'] for e in k.get('events?after=0')]
