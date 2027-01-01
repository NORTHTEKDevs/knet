# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""knet's tests in one command. `sh test/one.sh` starts it. test/README.md says what each proves.

    python -u test/one.py                  the default set: no administrator, no internet after the
                                           first build, no virtual machine, no packaging first
    python -u test/one.py --all            everything there is
    python -u test/one.py --only far,ovpn  some of it, from either set
    python -u test/one.py --skip app,look
    python -u test/one.py --list           what there is, what each needs and about how long it takes

Suites that would get in each other's way (the same loopback addresses, the same folders)
are in one lane and run one after another; the lanes run side by side, as many as --beside
allows. With --hot no suite starts while the graphics processor is hotter than that. A PC that
is plugged in does not fall asleep meanwhile. Only the building steps that the chosen suites
need are run first; --no-build runs none and takes what is there. A suite whose needs are
missing on this PC is SKIPPED, with the reason, and never counts as passed. What a suite
printed is in test/out/<suite>.log. The last line says how many passed, failed and were
skipped; the exit code is 0 only when something passed and nothing failed."""
import argparse
import ctypes
import importlib.util
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / 'test' / 'out'
HIDDEN = subprocess.CREATE_NO_WINDOW
# Git's bash, not the one Windows has for its Linux subsystem
_git = shutil.which('git')
SH = next((str(p) for p in ([pathlib.Path(_git).parents[1] / 'bin' / 'bash.exe'] if _git else []) if p.exists()),
          None) or (shutil.which('bash') or r'C:\Program Files\Git\bin\bash.exe')
PY = sys.executable
TOOLS = pathlib.Path(os.environ.get('KNET_TOOLS') or ROOT / '.tools')
KRYOS = pathlib.Path(os.environ.get('KRYOS') or ROOT / 'kryos' / 'bin' / 'kryos.exe')


def sh(line):
    return [SH, '-c', 'unset MSYS_NO_PATHCONV; ' + line]


def py(line):
    return [PY, '-u'] + line.split()


PANE = ROOT / 'test' / 'window' / 'pane' / 'out'
PACKED = ROOT / 'dist' / 'knet' / 'knet.exe'

# name, lane, how many places it takes, command, limit in seconds, what it needs, about how many minutes
SUITES = [
    # the program; its suite has four lanes of its own
    ('app', 'app', 4, sh('sh test/app/all.sh'), 4500, 'compiler node openssl window', 20),
    ('trackers', 'app', 1, sh('cd test/app && python -u build.py && python -u trackers_test.py'), 600, 'compiler internet', 2),
    ('update', 'app', 1, sh('cd test/app && python -u build.py && python -u update_test.py'), 600, 'compiler internet', 3),
    ('window', 'app', 1, py('test/app/window_test.py'), 300, 'package', 1),
    ('install', 'app', 1, py('test/install/install_test.py'), 900, 'package', 5),
    ('planted', 'app', 1, py('test/install/planted_test.py dist/knet/knet.exe'), 120, 'package', 1),
    ('service', 'app', 1, sh('(cd test/app && python -u build.py) && sh test/service/build.sh && python -u test/service/service_test.py'), 600, 'compiler', 2),
    # those with a name server on 127.77.0.53
    ('server', 'names', 1, None, 3000, 'compiler openssl', 8),
    ('link', 'names', 1, sh('bash test/link/run.sh'), 2400, 'compiler cargo', 5),
    ('e2e', 'names', 1, sh('sh test/e2e/run.sh --no-build'), 3600, 'compiler cargo package internet edge window', 6),
    # the parts by themselves
    ('mem', 'parts', 1, sh('sh test/mem/run.sh'), 300, 'compiler', 1),
    ('natives', 'parts', 1, sh('sh test/natives/run.sh'), 300, 'compiler', 1),
    ('stack', 'parts', 1, sh('sh test/stack/run.sh'), 900, 'compiler cargo', 5),
    ('winnet', 'parts', 1, sh('sh test/winnet/run.sh'), 900, 'compiler cargo wintun', 2),
    ('wg', 'parts', 1, sh('bash test/wg/run.sh'), 1800, 'compiler cargo', 11),
    ('free', 'parts', 1, sh('bash test/free/run.sh'), 600, 'compiler openssl cryptography', 2),
    ('tools', 'parts', 1, sh('bash test/tools/run.sh'), 600, 'compiler openssl', 1),
    ('proxy', 'proxy', 1, sh('sh test/proxy/run.sh'), 3600, 'compiler openssl', 13),
    ('http', 'proxy', 1, py('test/http/run.py'), 300, 'compiler', 1),
    ('wire', 'proxy', 1, py('test/logic-wire/test.py'), 300, 'compiler', 2),
    ('rules', 'proxy', 1, sh('bash test/logic-rules/run.sh'), 300, 'compiler', 1),
    ('stats', 'proxy', 1, sh('bash test/logic-stats/run.sh'), 300, 'compiler', 1),
    ('win', 'proxy', 1, py('test/win/run.py'), 300, 'compiler', 1),
    ('json', 'proxy', 1, py('test/json/run.py'), 300, 'compiler', 1),
    ('pack', 'proxy', 1, py('-I test/pack/advisories_test.py'), 120, '', 1),
    ('tunnel', 'tunnel', 1, sh('bash test/tunnel/run.sh'), 1500, 'compiler', 6),
    ('ovpn', 'tunnel', 1, sh('bash test/ovpn/run.sh'), 1500, 'compiler cargo cryptography', 1),
    ('vpnd', 'tunnel', 1, sh('bash test/vpnd/run.sh'), 900, 'cargo cryptography', 3),
    ('far', 'tunnel', 1, sh('bash test/far/run.sh'), 1500, 'compiler cargo release', 3),
    # knet's window: what it does, and what it looks like against the recorded pages
    ('page 1', 'page', 1, py('test/ui/test_ui.py'), 900, 'compiler node window', 8),
    ('page 2', 'page', 1, py('test/ui/test_ui.py'), 900, 'compiler node window', 8),
    ('own', 'page', 1, py('test/window/own/own.py'), 900, 'compiler node window', 5),
    ('look base', 'look', 1, sh('sh test/window/base/run.sh'), 300, 'compiler', 1),
    ('look text', 'look', 1, sh('sh test/window/text/run.sh'), 300, 'compiler node edge pages', 2),
    ('look tree', 'look', 1, sh('sh test/window/tree/run.sh'), 600, 'compiler node edge pages', 3),
    ('look box', 'look', 1, sh('sh test/window/box/run.sh'), 900, 'compiler node edge pages', 5),
    ('look draw', 'look', 1, sh('sh test/window/draw/run.sh ../ref/pics'), 600, 'compiler node edge pictures', 3),
    # last, alone: the real thing
    ('live', 'last', 1, py('test/live/free_live.py'), 1800, 'package internet edge', 15),
    ('winvm', 'last', 1, py('-I test/winvm/run.py'), 7200, 'package vm', 90),
]
MORE_ENV = {'window': {'KNET_EXE': str(PACKED)}, 'page 1': {'KNET_PART': '1/2'}, 'page 2': {'KNET_PART': '2/2'}}
# a suite with one of these needs is not in the default set
ONLY_WITH_ALL = {'internet', 'vm', 'package'}
# A limit holds for the time a suite waits for its turn too (SoakLock in test/beside.py).

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--all', action='store_true')
ap.add_argument('--only', default='')
ap.add_argument('--skip', default='')
ap.add_argument('--list', action='store_true')
ap.add_argument('--no-build', action='store_true')
ap.add_argument('--beside', type=int, default=max(2, min(7, (os.cpu_count() or 4) // 2)))
ap.add_argument('--hot', type=int, default=0)
a = ap.parse_args()
only = [x.strip() for x in a.only.split(',') if x.strip()]
skip = [x.strip() for x in a.skip.split(',') if x.strip()]


def named(name, names):
    return name in names or name.split()[0] in names


def default(s):
    return not ONLY_WITH_ALL & set(s[5].split())


unknown = [x for x in only + skip if not any(named(s[0], [x]) for s in SUITES) and not x.startswith('server ')]
if unknown:
    sys.exit('there is no suite ' + ', '.join(unknown) + ' (see --list)')
want = [s for s in SUITES if (named(s[0], only) if only else a.all or default(s)) and not named(s[0], skip)]
if a.list:
    print('%-10s %-8s %-6s %s' % ('suite', 'set', 'min', 'needs'))
    for s in SUITES:
        print('%-10s %-8s %-6d %s' % (s[0], 'default' if default(s) else '--all', s[6], s[5]))
    print('Minutes are rough and depend on the PC. A first run also builds, and cargo downloads crates.')
    sys.exit()


def found(command):
    """Is the program there, as Git's bash sees it?"""
    return subprocess.run([SH, '-c', 'command -v ' + command], capture_output=True, creationflags=HIDDEN).returncode == 0


def module(name):
    return importlib.util.find_spec(name) is not None


def edge():
    places = [os.environ.get('KNET_EDGE') or ''] + [os.path.join(os.environ.get(v) or '', r'Microsoft\Edge\Application\msedge.exe')
                                                    for v in ('ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA')]
    return any(os.path.isfile(p) for p in places)


def online():
    try:
        socket.create_connection(('example.com', 443), 5).close()
        return True
    except OSError:
        return False


def compiler():
    return KRYOS.is_file() and (bool(os.environ.get('KRYOS')) or (ROOT / 'kryos' / 'lib' / 'kryos_stdlib_native.lib').is_file())


def release():
    """What linux/llvm-windows.sh, the optimised build, asks for."""
    return all((TOOLS / p).is_file() for p in ('zig/ziglang/zig.exe', 'zig/bin/clang.exe', 'target-cross/release/kryos.exe'))


def vm():
    image = os.environ.get('KNET_WINVM_IMAGE') or TOOLS / 'winvm' / 'server2025.vhdx'
    return os.path.isfile(image) and (TOOLS / 'qemu' / 'root' / 'bin' / 'qemu-system-x86_64w.exe').is_file()


def drive():
    """knet's window without a window, the newer of the two builds."""
    there = [p for p in (PANE / 'drive-fast.exe', PANE / 'drive.exe') if p.is_file()]
    return max(there, key=lambda p: p.stat().st_mtime) if there else None


# need: (is it there?, what to say when not)
NEEDS = {
    'compiler': (compiler, 'no Kryos compiler in kryos/ (run sh setup.sh, or set KRYOS)'),
    'release': (release, 'the tools of the optimised build are not in %s' % TOOLS),
    'cargo': (lambda: found('cargo'), 'cargo (Rust) is not installed'),
    'node': (lambda: found('node'), 'Node.js is not installed'),
    'openssl': (lambda: found('openssl'), 'no openssl (Git for Windows brings it)'),
    'cryptography': (lambda: module('cryptography'), 'Python package cryptography is missing (pip install -r test/requirements.txt)'),
    'edge': (lambda: edge() and module('playwright'), 'needs Microsoft Edge and the Python package playwright (pip install -r test/requirements.txt)'),
    'wintun': (lambda: (TOOLS / 'wintun/x/wintun/bin/amd64/wintun.dll').is_file(), 'wintun.dll is not in the tool folder (run sh setup.sh)'),
    'internet': (online, 'no internet'),
    'vm': (vm, 'no Windows test machine (see test/README.md)'),
}
# What is built before the suites that need it: name -> (command, limit, what it needs, is it there?, what to say)
PREPARE = {
    'package': (lambda: sh('KNET_LINUX=1 sh package.sh'), 900, 'compiler release', PACKED.is_file, 'dist/knet is not built'),
    'window': (lambda: sh('sh test/window/pane/run.sh fast' if release() else 'sh test/window/pane/run.sh'), 600, 'compiler',
               lambda: drive() is not None, "knet's window for tests is not built"),
    'pages': (lambda: py('test/window/ref/record.py --if-needed'), 1500, 'node edge',
              lambda: any((ROOT / 'test/window/ref/out').glob('*')), 'the recorded pages are not there'),
    'pictures': (lambda: py('test/window/ref/record.py --pictures --if-needed'), 1500, 'node edge pictures',
                 lambda: any((ROOT / 'test/window/ref/pics').glob('*')), 'the recorded pictures are not there'),
}
NEEDS['pictures'] = (lambda: module('PIL') and module('numpy'), 'Python packages pillow and numpy are missing (pip install -r test/requirements.txt)')

known = {}


def missing(words):
    """The reasons why these needs are not met on this PC."""
    why = []
    for w in words:
        if w in PREPARE:
            # 'pictures' is both a step and the packages the step's suites need
            _, _, needs, there, says = PREPARE[w]
            if a.no_build:
                if not there():
                    why.append(says + ' (leave out --no-build)')
                why += missing(['pictures_only'] if w == 'pictures' else [])
            else:
                why += missing([x if x != 'pictures' else 'pictures_only' for x in needs.split()])
            continue
        key = 'pictures' if w == 'pictures_only' else w
        if key not in known:
            known[key] = NEEDS[key][0]()
        if not known[key]:
            why.append(NEEDS[key][1])
    return list(dict.fromkeys(why))


say_lock = threading.Lock()
passed, failed, skipped = [], [], []


class Places:
    """How many suites may run beside each other; a big one takes more than one place."""

    def __init__(self, n):
        self.n, self.free, self.waits, self.lock = n, n, [], threading.Condition()

    def take(self, n):
        n, me = min(n, self.n), object()
        with self.lock:
            self.waits.append(me)
            self.lock.wait_for(lambda: self.waits[0] is me and self.free >= n)
            self.waits.pop(0)
            self.free -= n
            self.lock.notify_all()
        return n

    def give(self, n):
        with self.lock:
            self.free += n
            self.lock.notify_all()


places = Places(max(1, a.beside))


def cool_down():
    """With --hot: a PC that is too hot gets a rest first, at most ten minutes."""
    for i in range(40 if a.hot else 0):
        try:
            r = subprocess.run(['nvidia-smi', '--query-gpu=temperature.gpu', '--format=csv,noheader'], capture_output=True, text=True, timeout=20, creationflags=HIDDEN)
            now = int(r.stdout.split()[0])
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            return
        if now <= a.hot:
            return
        if i == 0:
            say('       %d C: waiting until it is cooler' % now)
        time.sleep(15)


class Power(ctypes.Structure):
    _fields_ = [('ac', ctypes.c_ubyte), ('flag', ctypes.c_ubyte), ('percent', ctypes.c_ubyte), ('saver', ctypes.c_ubyte), ('left', ctypes.c_ulong), ('full', ctypes.c_ulong)]


def stay_awake():
    """A PC that falls asleep in the middle spoils everything that measures time. Asks
    Windows not to while this program runs and the PC is plugged in; nothing is set."""
    had = None
    while True:
        p = Power()
        ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(p))
        if (p.ac == 1) != had:
            had = p.ac == 1
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000001 if had else 0x80000000)
        time.sleep(20)


def say(text):
    with say_lock:
        print(text, flush=True)


def skip_suite(name, why):
    say('SKIPPED %-12s %s' % (name, '; '.join(why)))
    skipped.append(name)


def run(name, command, limit, takes=1, step=False):
    n = places.take(takes)
    try:
        cool_down()
        # a branch of the registry of its own: HKCU\\Software\\knet-test\\<this>
        env = {'KNET_TEST_KEY': 'one-' + re.sub(r'[^a-z0-9]+', '-', name)}
        if drive():
            env['KNET_DRIVE'] = str(drive())
        if a.all:
            if 'internet' not in known:
                known['internet'] = online()
            env['KNET_INTERNET'] = os.environ.get('KNET_INTERNET', '1' if known['internet'] else '')
            env['KNET_VM'] = os.environ.get('KNET_VM', '1' if (TOOLS / 'qemu').is_dir() else '')
        return run_now(name, command, limit, dict(env, **MORE_ENV.get(name, {})), step)
    finally:
        places.give(n)


def run_now(name, command, limit, env, step):
    """Runs one suite; its output goes to a file, one line of it to the screen."""
    log = OUT / (name.replace(' ', '-') + '.log')
    t = time.time()
    with open(log, 'wb') as f:
        try:
            r = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                               env=dict(os.environ, **env), timeout=limit, creationflags=HIDDEN).returncode
        except subprocess.TimeoutExpired:
            r = 'no end after %d s' % limit
        except OSError as e:
            r = str(e)
    text = log.read_text('utf-8', 'replace')
    ok = len(re.findall(r'(?m)^ok\b', text))
    fail = re.findall(r'(?m)^(?:FAIL\b.*|.*\bPROBLEM\b.*)', text)
    good = r == 0 and not fail
    say('%-7s %-12s %4d s%s%s' % ('ok' if good else 'FAILED', name, time.time() - t, '  %d checks' % ok if ok else '',
                                  '' if good else '  exit %s, see %s' % (r, log.relative_to(ROOT))))
    # parts a suite left out by itself
    for line in re.findall(r'(?m)^skip\b.*', text)[:8]:
        say('         ' + line.strip()[:200])
    for line in fail[:8]:
        say('         ' + line.strip()[:200])
    if not good:
        failed.append(name)
    elif not step:
        passed.append(name)
    return good


def server_suite():
    """The practice and rented server: its tests side by side, the crowd of strangers alone."""
    if not run('server build', sh('sh test/server/build.sh'), 300, step=True):
        return
    names = sorted(p.stem for p in (ROOT / 'test' / 'server').glob('t_*.py') if 'server ' + p.stem not in skip)
    alone = [n for n in names if n in ('t_strangers', 't_speed', 't_soak', 't_leak')]
    beside = [n for n in names if n not in alone]
    crowd = [threading.Thread(target=run, args=('server ' + n, py('test/server/%s.py' % n), 2400)) for n in beside]
    for i in range(0, len(crowd), 4):
        for t in crowd[i:i + 4]:
            t.start()
        for t in crowd[i:i + 4]:
            t.join()
    for n in alone:
        run('server ' + n, py('test/server/%s.py' % n), 2400)


def lane(suites):
    for name, _, takes, command, limit, needs, _ in suites:
        broken = [w for w in needs.split() if w in PREPARE and 'prepare ' + w in failed]
        if broken:
            say('FAILED  %-12s not run: the step "%s" before it failed' % (name, broken[0]))
            failed.append(name)
        elif name == 'server':
            server_suite()
        else:
            run(name, command, limit, takes)


OUT.mkdir(exist_ok=True)
threading.Thread(target=stay_awake, daemon=True).start()
start = time.time()
can = []
for s in want:
    why = missing(s[5].split())
    if why:
        skip_suite(s[0], why)
    else:
        can.append(s)
if not a.no_build:
    steps = [w for w in PREPARE if any(w in s[5].split() for s in can)]
    first = [threading.Thread(target=run, args=('prepare ' + w, PREPARE[w][0](), PREPARE[w][1], 1, True)) for w in steps]
    for t in first:
        t.start()
    for t in first:
        t.join()
lanes = {}
for s in can:
    lanes.setdefault(s[1], []).append(s)
last = lanes.pop('last', [])
threads = [threading.Thread(target=lane, args=(s,)) for s in lanes.values()]
for t in threads:
    t.start()
for t in threads:
    t.join()
lane(last)
print('after %d minutes' % round((time.time() - start) / 60))
left_out = [s[0] for s in SUITES if s not in want]
if left_out:
    print('not chosen: ' + ', '.join(left_out))
if skipped:
    print('skipped: ' + ', '.join(skipped))
if failed:
    print('failed: ' + ', '.join(failed))
good = passed and not failed
print('%s: %d passed, %d failed, %d skipped' % ('PASSED' if good else 'FAILED', len(passed), len(failed), len(skipped)))
sys.exit(0 if good else 1)
