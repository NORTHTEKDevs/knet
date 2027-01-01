# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The installer, the updater and the uninstaller, the way Windows runs them.

    sh package.sh                       (or KNET_BUILD=debug sh package.sh)
    python test/install/install_test.py [part of a test name ...]

Every place is redirected into test/install/build and HKCU\\Software\\knet-test;
at the end the real Desktop, Start menu, registry and program folder are checked
to be as they were. What opens a window does it on a desktop nobody sees. KNET_OLD=<folder with the old install.ps1>
runs the tests against the installer of the first version.
"""
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import time
import winreg

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'app'))
import desk
import lib
from lib import check

desk.enter()

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
DIST = ROOT / 'dist' / 'knet'
BUILD = HERE / 'build'
OLD = os.environ.get('KNET_OLD')
POWERSHELL = os.environ['SystemRoot'] + r'\System32\WindowsPowerShell\v1.0\powershell.exe'
APP = 'Uninstall\\knet'
# what the installer copies, written down here a second time on purpose
SHIPS = ('knet.exe', 'knet.ico', 'wintun.dll', 'wintun-LICENSE.txt', 'trackers.txt', 'licences.txt', 'LICENSE.txt',
         'LICENSE-EXCEPTION.txt', 'NOTICE.txt', 'SOURCE.txt', 'README.txt', 'setup.ps1', 'Uninstall knet.cmd', 'ui', 'server')


def ps(script, **env):
    out = subprocess.run([POWERSHELL, '-NoProfile', '-Command', '[Console]::OutputEncoding = [Text.Encoding]::UTF8; ' + script],
                         env=dict(os.environ, **env), capture_output=True, creationflags=lib.FLAGS, timeout=60)
    return out.stdout.decode('utf-8', 'replace').strip()


def version_of(exe):
    return ps('$v = [Diagnostics.FileVersionInfo]::GetVersionInfo($env:F); "$($v.ProductVersion)|$($v.CompanyName)|$($v.ProductName)|$($v.FileDescription)|$($v.Comments)"', F=str(exe))


def shortcut(path):
    """(target, start in, icon) of a .lnk, read by the Shell, which knows all letters."""
    got = ps('$l = (New-Object -ComObject Shell.Application).NameSpace($env:F).ParseName("knet.lnk").GetLink; "$($l.Path)|$($l.WorkingDirectory)"', F=str(path.parent))
    return got.split('|') if '|' in got else ['', '']


def files(folder):
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.rglob('*')) if p.is_file()}


class Place:
    """One pretend PC: a program folder and everything around it."""

    def __init__(self, name, source=DIST, under=''):
        self.root = BUILD / name
        shutil.rmtree(self.root, ignore_errors=True)
        base = self.root / under if under else self.root
        base.mkdir(parents=True)
        self.to = base / 'Programs' / 'knet'
        self.side = base / 'Programs' / 'knet-test'
        self.data = base / 'data'
        self.source = base / 'got' / 'knet' if under else source
        if under:
            shutil.copytree(source, self.source)
        self.env = lib.with_env(KNET_INSTALL_DIR=str(self.to), KNET_TEST=str(self.data))
        for k in list(self.env):
            if k.startswith('KNET_INSTALL_') and k != 'KNET_INSTALL_DIR':
                del self.env[k]
        lib.reg_clear()
        for sub in ('Uninstall\\knet', 'Uninstall', 'StartupApproved'):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, lib.KEY + sub)
            except OSError:
                pass

    def run(self, command, cwd=None, **more):
        env = dict(self.env, **{k if k.startswith('KNET') else 'KNET_INSTALL_ANSWER_' + k: v for k, v in more.items()})
        p = subprocess.run(command, env=env, cwd=cwd or str(BUILD), capture_output=True, creationflags=lib.FLAGS, timeout=180)
        self.said = (p.stdout + p.stderr).decode('utf-8', 'replace') + (p.stdout + p.stderr).decode('cp850', 'replace')
        return p.returncode

    def install(self, args='quiet', source=None, **more):
        source = source or self.source
        if OLD:
            return self.run([POWERSHELL, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(pathlib.Path(OLD) / 'install.ps1')],
                            KNET_FROM=str(source), **more)
        # what a double click does
        return self.run(f'cmd.exe /d /c ""{source}\\Install knet.cmd" {args}"', **more)

    def uninstall(self, quiet=True, **more):
        """The string in "Installed apps", started the way Windows starts it."""
        command = lib.reg(APP).get('QuietUninstallString' if quiet else 'UninstallString')
        if not command:
            self.said = 'no entry in Installed apps'
            return -99
        return self.run(command, cwd=os.environ['SystemRoot'] + r'\System32', **more)

    def links(self):
        side = pathlib.Path(f'{self.to}-shortcuts') / 'knet.lnk' if OLD else None
        return [side] if OLD else [self.side / 'Desktop' / 'knet.lnk', self.side / 'StartMenu' / 'knet.lnk']

    def version(self):
        return version_of(self.to / 'knet.exe').split('|')[0] if (self.to / 'knet.exe').exists() else ''

    def leftovers(self):
        left = [str(p) for p in (self.to, pathlib.Path(f'{self.to}.old'), pathlib.Path(f'{self.to}.new'), *self.links()) if p.exists()]
        if lib.reg(APP):
            left.append('Installed apps entry')
        if 'knet' in lib.reg('Run'):
            left.append('Run entry')
        if 'knet-restore' in lib.reg('RunOnce'):
            left.append('RunOnce entry')
        return left


def older(name='older', version='0.1.0'):
    """dist/knet as an earlier version would have been."""
    folder = BUILD / name / 'knet'
    shutil.rmtree(folder.parent, ignore_errors=True)
    shutil.copytree(DIST, folder)
    subprocess.run([sys.executable, '-I', str(ROOT / 'pack' / 'windows.py'), str(folder / 'knet.exe'), str(folder / 'knet.ico'), version],
                   check=True, creationflags=lib.FLAGS)
    (folder / 'ui' / 'gone-in-the-next-version.js').write_text('old')
    return folder


def start(place, **kw):
    """The installed knet, in test mode, with its data in the place's folder."""
    lib.EXE, lib.BUILD = place.to / 'knet.exe', place.data.parent
    return lib.Knet(place.data.name, fresh=False, **kw)


def end(proc):
    """A process this test started."""
    if proc.poll() is None:
        proc.kill()
        proc.wait(5)


# --- the tests ---------------------------------------------------------------

def test_exe_properties():
    got = version_of(DIST / 'knet.exe').split('|')
    version = [l for l in (ROOT / 'kryos.toml').read_text().splitlines() if l.startswith('version')][0].split('"')[1]
    check(got[0] == version, 'knet.exe has the version of kryos.toml', got)
    check(got[1] == 'Northtek' and got[2] == 'knet' and got[3] == 'knet' and 'tunnel' in got[4], 'knet.exe says who, what and why', got)
    right = ps('[Diagnostics.FileVersionInfo]::GetVersionInfo($env:F).LegalCopyright', F=str(DIST / 'knet.exe'))
    check(right == 'Copyright (C) 2026 Northtek. GPL-3.0-or-later.', 'and whose it is and under which licence', right)
    check((DIST / 'knet.ico').stat().st_size > 10000, 'the icon is there')


def test_no_account_name():
    """Nobody who gets the folder learns what the account on the building PC is called: pack/names.py
    finds a path of that account in what was built, and package.sh stops then."""
    def names(*args, who='Some.Body'):
        return subprocess.run([sys.executable, '-I', str(ROOT / 'pack' / 'names.py'), *map(str, args)], env=dict(os.environ, USERPROFILE='C:\\Users\\' + who), creationflags=lib.FLAGS, capture_output=True, text=True)
    folder = BUILD / 'names'
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    paths = ['C:\\Users\\Some.Body\\.cargo\\registry\\a.rs', 'c:/users/some.body/x.c', 'C:\\\\Users\\\\Some.Body\\\\y', 'C:\\Users\\SOME.BODY\\CARGO~1\\z']
    keep = ['Some.Body alone', 'C:\\Users\\SomexBody\\a', 'C:\\Users\\Public\\b']
    for code in ('ascii', 'utf-16-le'):
        (folder / f'{code}-clean.bin').write_bytes(b'\x00\xff\x01' + '|'.join(keep).encode(code) + b'\x00\xfe')
        r = names(folder)
        check(r.returncode == 0, f'{code}: the name alone, and the folders of others, are no path of this account', r.stderr.strip()[-300:])
        for i, path in enumerate(paths):
            file = folder / f'{code}-{i}.bin'
            file.write_bytes(b'\x00\xff\x01' + '|'.join(keep + [path]).encode(code) + b'\x00\xfe')
            r = names(folder)
            check(r.returncode != 0 and 'A path of this PC is in what was built' in r.stderr and file.name in r.stderr, f'{code}: {path} is found, and the file is named', r.stderr.strip()[-300:])
            file.unlink()
    r = names(DIST, who=os.path.basename(os.environ['USERPROFILE']))
    check(r.returncode == 0, 'none in the folder that is handed out', r.stderr.strip()[-300:])


def test_fresh_install():
    p = Place('fresh')
    before = files(DIST)
    code = p.install()
    check(code == 0, 'install ends well', p.said)
    want = {k: v for k, v in before.items() if k != 'Install knet.cmd'}
    check(files(p.to) == want, 'the program folder holds what was given, without the installer cmd', sorted(set(files(p.to)) ^ set(want)))
    for link in p.links():
        target, cwd = shortcut(link)
        check(target.lower() == str(p.to / 'knet.exe').lower(), f'{link.parent.name} shortcut leads to the installed knet', target)
        check(cwd.lower() != str(p.to).lower() and cwd != '', f'{link.parent.name} shortcut does not start inside the program folder', cwd)
    e = lib.reg(APP)
    check(e.get('DisplayName') == 'knet' and e.get('DisplayVersion') == version_of(DIST / 'knet.exe').split('|')[0], 'Installed apps: name and version', e)
    check(e.get('Publisher') == 'Northtek' and e.get('DisplayIcon') == str(p.to / 'knet.ico'), 'Installed apps: publisher and icon', e)
    check(e.get('NoModify') == 1 and e.get('NoRepair') == 1 and e.get('InstallLocation') == str(p.to), 'Installed apps: no modify, no repair, where', e)
    size = sum(f.stat().st_size for f in p.to.rglob('*') if f.is_file()) // 1024
    check(abs(e.get('EstimatedSize', 0) - size) <= 2, 'Installed apps: size in KB', (e.get('EstimatedSize'), size))
    check('setup.ps1' in e.get('UninstallString', '') and e.get('QuietUninstallString', '').endswith(' quiet'), 'Installed apps: both ways to remove', e)
    check(files(DIST) == before, 'the folder it came from is untouched')
    check(not list(p.to.parent.glob('knet.*')), 'no half folder is left beside it', list(p.to.parent.glob('knet*')))
    code = p.install(args='', START='no')
    check(code == 0 and 'installed again' in p.said and 'Start it now?' in p.said, 'a second run says so and offers to start', p.said)


def test_start_offer():
    p = Place('offer')
    code = p.install(args='', START='yes')
    ok = lib.wait(lambda: (p.data / 'url.txt').exists(), 15)
    check(code == 0 and ok, 'Yes to "Start it now?" starts the installed knet', p.said)
    if ok:
        lib.EXE, lib.BUILD = p.to / 'knet.exe', p.data.parent
        k = lib.Knet.__new__(lib.Knet)
        k.dir, k.key, k.local = p.data, '', __import__('threading').local()
        k.sign_in()
        k.post('quit')
        check(lib.wait(lambda: not (p.data / 'run.json').exists(), 25), 'and it quits again')


def test_update_keeps_settings():
    p = Place('update', source=older())
    check(p.install() == 0 and p.version() == '0.1.0', 'the older version is installed', p.said)
    k = start(p)
    k.put('settings', {'minutes': 33, 'choice': 'timer', 'start_with_windows': True})
    k.stop()
    saved = (p.data / 'config.json').read_bytes()
    check(p.install(args='', source=DIST, START='no') == 0, 'the new installer runs over it', p.said)
    check(p.version() == version_of(DIST / 'knet.exe').split('|')[0] and lib.reg(APP).get('DisplayVersion') == p.version(), 'now the new version, also in Installed apps', p.version())
    check('updated from 0.1.0' in p.said and 'settings are as before' in p.said, 'it says from which version', p.said)
    check(not (p.to / 'ui' / 'gone-in-the-next-version.js').exists(), 'files of the old version are gone')
    check((p.data / 'config.json').read_bytes() == saved, 'settings are not touched')
    check('knet.exe' in lib.reg('Run').get('knet', ''), 'start with Windows stays', lib.reg('Run'))
    k = start(p)
    check(k.get('settings')['minutes'] == 33, 'the new knet reads them')
    k.stop()


def test_update_while_running():
    p = Place('running', source=older('older-running'))
    check(p.install() == 0, 'installed', p.said)
    k = start(p)
    try:
        # a knet in use on this PC holds the usual port
        k.put('settings', {'proxy_port': lib.free_port()})
        k.post('connect', {'mode': 'browsers', 'server': 'laptop'})
        check(k.until('on'), 'knet is on and holds the proxy setting', k.state())
        held = lib.reg('Internet')
        before = files(p.to)
        code = p.install(args='', source=DIST, QUIT='no', START='no')
        check(code == 1 and 'Nothing was changed' in p.said, 'No to "Go on?" stops', p.said)
        check(files(p.to) == before and k.proc.poll() is None and k.state()['status'] == 'on', 'and nothing has changed, knet is still on')
        with open(p.to / 'trackers.txt', 'rb'):
            code = p.install(args='', source=DIST, QUIT='yes', START='no')
        check(code == 1 and 'turned off for this' in p.said and files(p.to) == before, 'a held file after knet has quit: it says that knet is off now', p.said)
        k.stop()
        k = start(p)
        k.post('connect', {'mode': 'browsers', 'server': 'laptop'})
        check(k.until('on'), 'on again', k.state())
        held = lib.reg('Internet')
        code = p.install(args='', source=DIST, QUIT='yes', START='no')
        check(code == 0 and 'knet is running' in p.said, 'Yes: the update runs', p.said)
        check(k.proc.poll() == 0, 'knet quit by itself (exit 0), it was not ended by force', k.proc.poll())
        now = lib.reg('Internet')
        check(held.get('ProxyEnable') == 1 and now.get('ProxyEnable', 0) == 0, 'and put the proxy setting back first', (held, now))
        check(not (p.data / 'run.json').exists() and p.version() != '0.1.0', 'new version in place', p.version())
    finally:
        k.stop()


def test_update_with_its_window_open():
    p = Place('looking', source=older('older-looking'))
    check(p.install() == 0, 'installed', p.said)
    p.env['KNET_TEST_WINDOW'] = '1'
    k = start(p, env={'KNET_TEST_WINDOW': '1'})
    try:
        open_ = lib.wait(desk.windows, 20)
        check(open_ and len(open_) == 1, 'knet shows its window', open_)
        code = p.install(args='', source=DIST, QUIT='yes', START='yes')
        check(code == 0 and 'updated from 0.1.0' in p.said, 'the update runs while it is open', p.said)
        check(k.proc.poll() == 0 and not open_[0].there(), 'knet quit by itself and its window went with it', k.proc.poll())
        new = lib.wait(desk.windows, 20)
        check(new and len(new) == 1 and p.version() != '0.1.0', 'started again by the installer, the new version shows its window', new)
        check(p.uninstall(QUIT='yes', DATA='no') == 0 and not p.leftovers(), 'uninstalled while its window is open: nothing is left', (p.said, p.leftovers()))
        check(lib.wait(lambda: not desk.windows(), 10), 'and the window is gone', desk.windows())
    finally:
        k.stop()


# Up to 0.4 knet showed itself in a browser window with a profile of its own. This stands for it:
# a program with that folder in its command line, a window, and a file in the folder held open.
BROWSER = 'import sys, tkinter, pathlib; f = open(pathlib.Path(sys.argv[1].split("=", 1)[1]) / "lockfile", "w"); t = tkinter.Tk(); t.title("stand-in"); print("there", flush=True); t.mainloop()'


def browser(folder):
    (folder / 'Default').mkdir(parents=True)
    (folder / 'Default' / 'Preferences').write_text('{}')
    b = subprocess.Popen([sys.executable, '-c', BROWSER, f'--user-data-dir={folder}'], stdout=subprocess.PIPE, creationflags=lib.FLAGS)
    b.stdout.readline()
    return b


def test_update_from_the_browser_version():
    p = Place('browser', source=older('older-browser'))
    check(p.install() == 0, 'installed', p.said)
    ours, other = browser(p.data / 'window'), browser(p.data / 'window2')
    try:
        check(p.install(source=DIST) == 0, 'the new version is installed over it', p.said)
        check(ours.poll() == 0, 'the old browser window was asked to close, and did', ours.poll())
        check(not (p.data / 'window').exists(), 'its profile is gone')
        check(other.poll() is None and (p.data / 'window2' / 'Default' / 'Preferences').exists(), 'another browser is left alone')
        again = browser(p.data / 'window')
        check(p.uninstall(DATA='no') == 0 and again.poll() == 0 and not (p.data / 'window').exists(), 'the uninstaller does the same', p.said)
        end(again)
    finally:
        end(ours)
        end(other)


def test_knet_that_will_not_go():
    p = Place('stubborn', source=older('older-stubborn'))
    check(p.install() == 0, 'installed', p.said)
    # a knet without a window cannot be asked to quit: a server run by hand
    folder = p.data.parent / 'srv'
    lib.EXE = p.to / 'knet.exe'
    lib.setup_code(folder, port := lib.free_port())
    srv = subprocess.Popen([str(p.to / 'knet.exe'), 'server', '--dir', str(folder), '--practice', '--port', str(port)],
                           env=p.env, creationflags=lib.FLAGS, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        lib.wait(lambda: lib.listening(port), 10)
        before = files(p.to)
        code = p.install(source=DIST)
        check(code == 1 and 'did not quit' in p.said, 'it says that knet did not quit', p.said)
        check(srv.poll() is None, 'the program was not ended by force', srv.poll())
        check(files(p.to) == before and p.version() == '0.1.0', 'no half installation')
        check(not list(p.to.parent.glob('knet.*')), 'the copy beside it is gone', list(p.to.parent.glob('knet*')))
    finally:
        end(srv)


def test_locked_file():
    p = Place('locked', source=older('older-locked'))
    check(p.install() == 0, 'installed', p.said)
    before = files(p.to)
    with open(p.to / 'trackers.txt', 'rb'):
        code = p.install(source=DIST)
        check(code == 1 and 'trackers.txt' in p.said and 'Nothing was changed' in p.said, 'a held file stops the update and is named', p.said)
    check(files(p.to) == before and not list(p.to.parent.glob('knet.*')), 'the installed knet is as it was', list(p.to.parent.glob('knet*')))
    # Windows: a folder cannot be renamed while a program works inside it
    holder = subprocess.Popen([os.environ['SystemRoot'] + r'\System32\PING.EXE', '-n', '60', '127.0.0.1'],
                              cwd=str(p.to / 'ui'), creationflags=lib.FLAGS, stdout=subprocess.DEVNULL)
    try:
        code = p.install(source=DIST)
        check(code == 1 and 'folder is in use' in p.said, 'a program working in the folder stops it', p.said)
        check(files(p.to) == before and p.version() == '0.1.0', 'and nothing changed')
        code = p.uninstall()
        check(code == 1 and (p.to / 'knet.exe').exists() and lib.reg(APP) and all(l.exists() for l in p.links()),
              'uninstall too: says so and removes nothing', (code, p.said))
    finally:
        end(holder)
    source = older('older-source')
    with open(source / 'wintun.dll', 'rb') as f:
        import msvcrt
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1000)
        code = p.install(source=source)
        check(code == 1 and 'could not be copied' in p.said, 'a file that cannot be read stops the install', p.said)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1000)
    check(files(p.to) == before and not list(p.to.parent.glob('knet.*')), 'and nothing changed')
    check(p.install(source=DIST) == 0 and p.version() != '0.1.0', 'free again: the update runs', p.said)


def used(p):
    """Install and use knet once, so that there is something to remove."""
    check(p.install() == 0, 'installed', p.said)
    k = start(p)
    k.put('settings', {'start_with_windows': True})
    k.stop()
    lib.reg_set('RunOnce', {'knet-restore': f'"{p.to}\\knet.exe" restore'})
    lib.reg_set('StartupApproved', {'knet': 'x'})


def test_uninstall_keeps_data():
    p = Place('remove')
    used(p)
    check('knet' in lib.reg('Run'), 'there is a Run entry to remove', lib.reg('Run'))
    code = p.uninstall()
    check(code == 0 and 'knet was removed' in p.said, 'the quiet string removes knet', p.said)
    check(p.leftovers() == [] and 'knet' not in lib.reg('StartupApproved'), 'nothing of the program is left', p.leftovers())
    check((p.data / 'config.json').exists() and 'still in' in p.said, 'settings stay, and it says where')
    check('ASK' not in p.said, 'quiet asks nothing')


def test_uninstall_with_data():
    for how in ('answer', 'word'):
        p = Place('wipe-' + how)
        used(p)
        if how == 'answer':
            code = p.uninstall(quiet=False, DATA='yes')
            check(code == 0 and 'Also delete your settings' in p.said, 'it asks about the settings', p.said)
        else:
            command = lib.reg(APP).get('QuietUninstallString', '') + ' data'
            code = p.run(command)
        check(code == 0 and p.leftovers() == [] and not p.data.exists(), f'{how}: everything is gone, settings too', (code, p.leftovers(), p.data.exists(), p.said))
    p = Place('keep')
    used(p)
    code = p.uninstall(quiet=False)
    check(code == 0 and (p.data / 'config.json').exists(), 'no answer means No: settings stay', p.said)
    p = Place('refused')
    used(p)
    code = p.uninstall(quiet=False, REMOVE='no')
    check(code == 0 and (p.to / 'knet.exe').exists() and lib.reg(APP), 'No to "Remove knet?" removes nothing', p.said)


def test_uninstall_twice_and_by_hand():
    p = Place('twice')
    used(p)
    command = lib.reg(APP).get('QuietUninstallString', 'cmd /c exit 99')
    code = p.run(f'cmd.exe /d /c ""{DIST}\\Uninstall knet.cmd" quiet"')
    check(code == 1 and 'not the installed knet' in p.said and (p.to / 'knet.exe').exists(), 'the one in the unpacked folder removes nothing', (code, p.said))
    # a double click on the one in the program folder, which it deletes
    code = p.run(f'cmd.exe /d /c ""{p.to}\\Uninstall knet.cmd" quiet"', cwd=str(p.to))
    check(code == 0 and p.leftovers() == [], 'Uninstall knet.cmd removes the folder it was started in', (code, p.leftovers(), p.said))
    check('cannot find' not in p.said, 'and cmd does not complain about its own file being gone', p.said)
    code = p.run(command)
    check(code != 0 and p.leftovers() == [], 'the old string a second time does no harm', (code, p.said))
    code = p.run(f'cmd.exe /d /c ""{DIST}\\Uninstall knet.cmd" quiet"')
    check(code == 0 and 'not installed' in p.said, 'uninstalling again says that knet is not installed', (code, p.said))


def test_uninstall_never_started():
    p = Place('never')
    check(p.install() == 0 and not p.data.exists(), 'installed, never started', p.said)
    code = p.uninstall()
    check(code == 0 and p.leftovers() == [] and not p.data.exists(), 'removed, and no data folder was left behind', (code, p.leftovers(), p.data.exists(), p.said))


def test_uninstall_while_running_and_after_a_crash():
    for how in ('running', 'ended hard'):
        p = Place('proxy-' + how.replace(' ', '-'))
        check(p.install() == 0, 'installed', p.said)
        lib.reg_set('Internet', {'ProxyEnable': 0, 'ProxyServer': 'theirs:1'})
        k = start(p)
        try:
            k.put('settings', {'proxy_port': lib.free_port()})
            k.post('connect', {'mode': 'browsers', 'server': 'laptop'})
            check(k.until('on') and lib.reg('Internet').get('ProxyEnable') == 1, f'{how}: knet holds the proxy setting', lib.reg('Internet'))
            if how == 'ended hard':
                # end the watcher first, or it puts the proxy back itself
                watch = lib.command_child(k.proc.pid, ' watch ')
                if watch:
                    subprocess.run(['taskkill', '/F', '/PID', str(watch)], capture_output=True, creationflags=lib.FLAGS)
                k.proc.kill()
                k.proc.wait(5)
                check(lib.reg('Internet').get('ProxyEnable') == 1, 'and it stays after a hard end')
            code = p.uninstall()
            back = lib.reg('Internet')
            check(code == 0 and back.get('ProxyEnable') == 0 and back.get('ProxyServer') == 'theirs:1', f'{how}: uninstall puts the connection back', (code, back, p.said))
            if how == 'running':
                check(k.proc.poll() == 0, 'knet quit by itself', k.proc.poll())
            check(p.leftovers() == [], f'{how}: nothing is left', p.leftovers())
        finally:
            end(k.proc)


def test_protected_part_and_block():
    p = Place('part')
    check(p.install() == 0, 'installed', p.said)
    part = p.side / 'part'
    part.mkdir(parents=True)
    code = p.uninstall(WINDOWS='no')
    check(code == 1 and 'nothing was removed' in p.said, 'Windows says no: it says so', p.said)
    check((p.to / 'knet.exe').exists() and lib.reg(APP) and all(l.exists() for l in p.links()), 'and nothing is removed', p.leftovers())
    p.data.mkdir(exist_ok=True)
    (p.data / 'leftover').write_text('')
    code = p.uninstall()
    check(code == 1 and 'still blocking' in p.said and 'WOULD ASK' not in p.said and (p.to / 'knet.exe').exists(), 'a block still in place stops the uninstall', p.said)
    (p.data / 'leftover').unlink()
    code = p.uninstall()
    check(code == 0 and p.said.count('WOULD ASK WINDOWS') and str(part) in p.said and p.leftovers() == [], 'with the part: one question to Windows', p.said)
    p = Place('noport')
    check(p.install() == 0 and p.uninstall() == 0 and 'WOULD ASK' not in p.said, 'without the part Windows is not asked', p.said)
    check(p.install() == 0 and p.uninstall(KNET_INSTALL_RULE='1') == 0 and 'WOULD ASK' in p.said, 'a firewall rule alone is removed too', p.said)
    check('the service knet' not in p.said, 'and no service is spoken of without one', p.said)
    # the service goes in the same one question as the part (the output is there
    # twice, read in two code pages)
    check(p.install() == 0 and p.uninstall(KNET_INSTALL_SERVICE='1') == 0 and p.said.count('WOULD ASK WINDOWS') == 2 and 'and the service knet' in p.said, 'a service is removed in that one question', p.said)
    check(p.install() == 0 and p.uninstall(KNET_INSTALL_SERVICE='1', WINDOWS='no') == 1 and 'nothing was removed' in p.said and (p.to / 'knet.exe').exists(), 'refused at the question: everything stays', p.said)
    setup = (p.source / 'setup.ps1').read_text(encoding='ascii')
    check('sc.exe' in setup and '$sc delete knet' in setup and 'service-install' not in setup, 'install adds no service; the elevated words of uninstall delete it', '')


def copy_of(name):
    """dist/knet as somebody unpacked it, in a folder of its own."""
    folder = BUILD / name / 'knet'
    shutil.rmtree(folder.parent, ignore_errors=True)
    shutil.copytree(DIST, folder)
    return folder


def test_which_windows():
    p = Place('windows')
    for pretend, words in (({'KNET_INSTALL_BUILD': '19040'}, 'build 19041'), ({'KNET_INSTALL_BUILD': '9600'}, 'build 19041'),
                           ({'KNET_INSTALL_BITS': '32'}, '32-bit Windows'), ({'KNET_INSTALL_ARCH': 'ARM64'}, 'Windows on ARM')):
        code = p.install(**pretend)
        check(code == 1 and words in p.said and 'was not installed' in p.said, f'{pretend}: refused with a sentence that says why', (code, p.said))
        check(p.leftovers() == [] and not p.side.exists(), f'{pretend}: and nothing was made', p.leftovers())
    code = p.install(KNET_INSTALL_BUILD='19041', KNET_INSTALL_BITS='64', KNET_INSTALL_ARCH='AMD64')
    check(code == 0 and (p.to / 'knet.exe').exists(), 'build 19041, 64-bit: installed', p.said)
    check(p.uninstall() == 0, 'removed', p.said)


def test_only_the_list():
    full = copy_of('full')
    for name in ('licences.txt', 'LICENSE.txt', 'LICENSE-EXCEPTION.txt', 'NOTICE.txt', 'SOURCE.txt', 'README.txt', 'wintun-LICENSE.txt'):
        (full / name).write_text(name)
    (full / 'server').mkdir(exist_ok=True)
    (full / 'server' / 'knet').write_text('the server program')
    wanted = {k: v for k, v in files(full).items() if k.split(os.sep)[0] in SHIPS}
    # what else may lie there when the zip is unpacked straight into Downloads
    (full / 'letter.txt').write_text('mine')
    (full / 'evil.dll').write_text('not knet')
    (full / 'photos').mkdir()
    (full / 'photos' / 'a.jpg').write_text('a')
    p = Place('list', source=full)
    check(p.install() == 0 and files(p.to) == wanted, 'only what knet consists of is copied', sorted(set(files(p.to)) ^ set(wanted)) or p.said)

    # an update: what the old knet had and the new one does not goes, the rest in the folder stays
    (p.to / 'install.ps1').write_text('the first installer')
    (p.to / 'my notes [1].txt').write_text('mine')
    (p.to / 'mine' / 'deeper').mkdir(parents=True)
    (p.to / 'mine' / 'deeper' / 'a.txt').write_text('a')
    small = copy_of('small')
    for name in ('licences.txt', 'LICENSE.txt', 'LICENSE-EXCEPTION.txt', 'NOTICE.txt', 'SOURCE.txt', 'README.txt', 'wintun-LICENSE.txt'):
        (small / name).unlink(missing_ok=True)
    shutil.rmtree(small / 'server', ignore_errors=True)
    wanted = {k: v for k, v in files(small).items() if k.split(os.sep)[0] in SHIPS}
    theirs = {k: v for k, v in files(p.to).items() if k.split(os.sep)[0] in ('my notes [1].txt', 'mine')}
    check(p.install(source=small) == 0, 'a download without the optional files installs', p.said)
    check(files(p.to) == dict(wanted, **theirs) and len(theirs) == 2, 'old files of knet are gone, other files are as they were', sorted(set(files(p.to)) ^ set(dict(wanted, **theirs))))
    check(not list(p.to.parent.glob('knet.*')), 'no half folder is left beside it', list(p.to.parent.glob('knet*')))
    check(p.uninstall() == 0 and p.leftovers() == [], 'removed', p.said)

    for needed in ('knet.exe', 'ui'):
        part = copy_of('part-' + needed)
        shutil.rmtree(part / needed) if (part / needed).is_dir() else (part / needed).unlink()
        p = Place('without-' + needed, source=part)
        code = p.install()
        check(code == 1 and 'not complete' in p.said and p.leftovers() == [], f'without {needed} nothing is installed, and it says so', (code, p.said))


def test_downloaded_mark():
    """Windows marks what came from the internet. The installed program is not marked; the download stays."""
    marked = copy_of('marked')
    every = [f for f in marked.rglob('*') if f.is_file()]
    for f in every:
        with open(f'{f}:Zone.Identifier', 'w') as m:
            m.write('[ZoneTransfer]\nZoneId=3\n')

    def with_mark(folder):
        return [str(f.relative_to(folder)) for f in folder.rglob('*') if f.is_file() and os.path.exists(f'{f}:Zone.Identifier')]

    p = Place('mark', source=marked)
    check(len(with_mark(marked)) == len(every) > 5, 'the download is marked', with_mark(marked))
    check(p.install() == 0 and (p.to / 'knet.exe').exists(), 'it installs', p.said)
    check(with_mark(p.to) == [], 'no installed file carries the mark', with_mark(p.to))
    check(len(with_mark(marked)) == len(every), 'the download keeps it', with_mark(marked))
    check(p.uninstall() == 0, 'removed', p.said)


def test_powershell_cannot_run_the_script():
    broken = copy_of('broken')
    (broken / 'setup.ps1').write_text('this is ( not a script')
    p = Place('noscript', source=broken)
    code = p.run(f'cmd.exe /d /c ""{broken}\\Install knet.cmd" quiet <nul"')
    check(code == 1 and 'did not run to its end' in p.said and p.leftovers() == [], 'the window stays with a sentence', (code, p.said))
    p = Place('told')
    code = p.install(KNET_INSTALL_BITS='32')
    check(code == 1 and 'did not run to its end' not in p.said, 'not when the script has said itself what is wrong', p.said)


def elevated_words(p):
    """What the test run says it would start with rights."""
    lines = [l for l in p.said.splitlines() if l.startswith('WOULD RUN: ')]
    return lines[0][len('WOULD RUN: '):] if lines else ''


def test_the_elevated_words():
    p = Place('words')
    check(p.install() == 0 and p.uninstall(KNET_INSTALL_SERVICE='1') == 0, 'removed, with a service', p.said)
    words = elevated_words(p)
    start_ = '-NoProfile -Command "$env:PSModulePath = $PSHOME + \'\\Modules\'; '
    check(words.startswith(start_), 'readable text, and the module folder of the system comes first', words)
    check(words.count('"') == 2 and words.endswith('"') and len(words) < 2000, 'one argument, no double quote inside, not too long', (len(words), words.count('"')))
    check('ncodedCommand' not in (DIST / 'setup.ps1').read_text(encoding='ascii'), 'nothing is encoded')
    script = words[len('-NoProfile -Command "'):-1]
    errors = ps('$e = $null; $null = [Management.Automation.Language.Parser]::ParseInput($env:S, [ref]$null, [ref]$e); $e.Count', S=script)
    check(errors == '0', 'PowerShell can read it', errors)

    # the same words with pretend places instead of the real ones, started the way setup.ps1 starts them
    pretend = BUILD / 'elevated' / "Jan O'Brien \u03a9" / 'Program Files'
    (pretend / 'knet').mkdir(parents=True, exist_ok=True)
    (pretend / 'knet' / 'knet.exe').write_text('protected copy')
    swaps = (("([Environment]::GetFolderPath('ProgramFiles'))", "'" + str(pretend).replace("'", "''") + "'"),
             ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\knet', 'HKCU:\\Software\\knet-test\\no-such-service'),
             ("& ($system + '\\netsh.exe')", '& Write-Output'))
    found = all(script.count(a) == 1 for a, b in swaps)
    if not check(found, 'the real places can be swapped for pretend ones', script):
        return
    for a, b in swaps:
        script = script.replace(a, b)
    # a folder name with letters outside the code page travels in the command itself
    code = ps('(Start-Process $env:P $env:A -WindowStyle Hidden -Wait -PassThru).ExitCode', P=POWERSHELL, A=f'-NoProfile -Command "{script}"')
    check(code == '0' and not (pretend / 'knet').exists() and pretend.exists(), 'they remove the protected folder and nothing around it', code)


def test_odd_paths():
    for i, under in enumerate(("Jan O'Brien", 'J\u00fcrgen M\u00f6\u00df', 'A & B 100% [1] ^ !x! (2)', '\u03a9 \u0142\u00f3d\u017a')):
        p = Place(f'odd{i}', under=under)
        code = p.install()
        ok = check(code == 0 and (p.to / 'knet.exe').exists(), f'{under!r}: install', p.said)
        if not ok:
            continue
        check([shortcut(l)[0] for l in p.links()] == [str(p.to / 'knet.exe')] * len(p.links()), f'{under!r}: both shortcuts', [shortcut(l) for l in p.links()])
        code = p.install()
        check(code == 0, f'{under!r}: install over it', p.said)
        code = p.uninstall()
        check(code == 0 and p.leftovers() == [], f'{under!r}: the string in Installed apps removes it', (code, p.leftovers(), p.said))
        p.install()
        code = p.run(f'cmd.exe /d /c ""{p.to}\\Uninstall knet.cmd" quiet"', cwd=str(p.to))
        check(code == 0 and p.leftovers() == [], f'{under!r}: Uninstall knet.cmd', (code, p.leftovers(), p.said))


def test_other_folders_are_left_alone():
    p = Place('foreign')
    p.to.mkdir(parents=True)
    (p.to / 'letter.txt').write_text('mine')
    code = p.install()
    check(code == 1 and 'something else' in p.said and [f.name for f in p.to.iterdir()] == ['letter.txt'], 'a folder with other things in it is not installed over', p.said)
    code = p.run(f'cmd.exe /d /c ""{DIST}\\Uninstall knet.cmd" quiet"')
    check((p.to / 'letter.txt').exists(), 'nor removed', p.said)
    p = Place('half')
    half = p.data.parent / 'half'
    half.mkdir()
    shutil.copy(DIST / 'Install knet.cmd', half)
    code = p.run(f'cmd.exe /d /c ""{half}\\Install knet.cmd" quiet <nul"')
    check(code == 1 and 'Unpack the whole knet folder' in p.said, 'the cmd alone says what to do', (code, p.said))


def real_places():
    """What must be the same before and after: read only."""
    out = []
    for key, value in ((r'Software\Microsoft\Windows\CurrentVersion\Uninstall\knet', None),
                       (r'Software\Microsoft\Windows\CurrentVersion\Run', 'knet'),
                       (r'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'knet-restore')):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                out.append((key, winreg.QueryValueEx(k, value)[0] if value else 'there'))
        except OSError:
            out.append((key, None))
    out.append(ps('foreach ($p in [Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs")) '
                  '{ $f = "$p\\knet.lnk"; if (Test-Path -LiteralPath $f) { "$f $((Get-Item -LiteralPath $f).LastWriteTimeUtc.Ticks)" } else { "none" } }'))
    local = pathlib.Path(os.environ['LOCALAPPDATA'])
    for folder in (local / 'Programs' / 'knet', pathlib.Path(os.environ['ProgramFiles']) / 'knet'):
        out.append(sorted((f.name, f.stat().st_mtime) for f in folder.iterdir()) if folder.exists() else None)
    out.append((local / 'knet').exists())
    return out


def main():
    assert (DIST / 'knet.exe').exists(), 'run package.sh first'
    BUILD.mkdir(exist_ok=True)
    before = real_places()
    wanted = sys.argv[1:]
    for name, test in list(globals().items()):
        if name.startswith('test_') and (not wanted or any(w in name for w in wanted)):
            print('---', name, flush=True)
            t = time.time()
            try:
                test()
            except Exception as e:
                check(False, name, repr(e)[:600])
            print(f'    {time.time() - t:.0f} s', flush=True)
    check(real_places() == before, 'the real Desktop, Start menu, registry and program folders are as before', (before, real_places()))
    lib.done()


main()
