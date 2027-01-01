# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Fetches what the build needs from outside into .tools (or KNET_TOOLS) and checks it:
zig, wintun, the tracker list and the Kryos sources with knet's changes to them (runtime/).

    python -I pack/fetch.py

What is already there is not downloaded again.
"""
import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = pathlib.Path(os.environ.get('KNET_TOOLS') or ROOT / '.tools').resolve()
CACHE = TOOLS / 'downloads'

KRYOS_URL = 'https://github.com/NORTHTEKDevs/kryos-lang.git'
KRYOS_COMMIT = '3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557'

# file name, SHA-256, address
ZIG = ('ziglang-0.17.1-py3-none-win_amd64.whl',
       '69c3dfc3aff6a297ec4017aa904782c0e450eb988982d7f675d83edce27526fb',
       'https://files.pythonhosted.org/packages/c8/6c/2013114fa780f0cf490cdc98bdd5bf7dce706a5dbd86e50ec4132cf7d4b1/'
       'ziglang-0.17.1-py3-none-win_amd64.whl')
WINTUN = ('wintun-0.14.1.zip',
          '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
          'https://www.wintun.net/builds/wintun-0.14.1.zip')
WINTUN_DLL = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
# The AdGuard DNS filter (GPL-3.0), as published at
# https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt. That file changes every day,
# so it is taken from one commit of the branch behind the page.
TRACKERS = ('adguard-dns-filter.txt',
            'b0a78ef7bd6153782d3a5a4a0ebaec1b066ac233c645e0f90d88aa5a161dee60',
            'https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/'
            '3e8a412c9c94e8489764f497badc0f79a80201ca/Filters/filter.txt')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def say(text):
    print(text, flush=True)


def download(what, path):
    """The file `what` at `path`, downloaded unless it is there and right."""
    name, want, url = what
    if path.is_file() and sha256(path) == want:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    say('Downloading %s' % url)
    part = path.with_name(path.name + '.part')
    try:
        request = urllib.request.Request(url, headers={'User-Agent': 'knet-setup'})
        with urllib.request.urlopen(request, timeout=120) as answer, open(part, 'wb') as out:
            shutil.copyfileobj(answer, out, 1 << 20)
    except OSError as e:
        sys.exit('Could not download %s (%s).\nCheck the internet connection and run this again, or save that '
                 'file yourself as %s' % (url, e, path))
    got = sha256(part)
    if got != want:
        part.unlink()
        sys.exit('%s is not the expected file (SHA-256 %s, expected %s), so it was not used.\nRun this again; '
                 'if it happens again, something between you and the server changes the file.' % (name, got, want))
    os.replace(part, path)
    return path


def unpack(what, to):
    archive = download(what, CACHE / what[0])
    if to.exists():
        shutil.rmtree(to)
    with zipfile.ZipFile(archive) as z:
        z.extractall(to)


def git(*args, src, env=None, cwd=None):
    command = ['git', '-C', str(src), '-c', 'core.autocrlf=false', '-c', 'core.longpaths=true'] if cwd is None else \
              ['git', '-c', 'core.autocrlf=false', '-c', 'core.longpaths=true']
    return subprocess.run(command + list(args), env=env, cwd=cwd, capture_output=True)


def must(result, what):
    if result.returncode:
        sys.exit('%s\n%s' % (what, result.stderr.decode('utf-8', 'replace').strip()))
    return result.stdout


def kryos():
    """.tools/kryos-src: the pinned commit plus runtime/. Only files whose content differs
    are written, so that cargo builds again only what a change touches."""
    src = TOOLS / 'kryos-src'
    src.mkdir(parents=True, exist_ok=True)
    if not (src / '.git').is_dir():
        must(git('init', '-q', src=src), 'git init failed.')
        git('config', 'core.autocrlf', 'false', src=src)
        git('config', 'core.longpaths', 'true', src=src)
    if git('cat-file', '-e', KRYOS_COMMIT + '^{commit}', src=src).returncode:
        say('Downloading the Kryos sources, commit %s' % KRYOS_COMMIT[:7])
        must(git('fetch', '-q', '--depth', '1', KRYOS_URL, KRYOS_COMMIT, src=src),
             'Could not download Kryos from %s. Check the internet connection and run this again.' % KRYOS_URL)
    head = git('rev-parse', '-q', '--verify', 'HEAD', src=src).stdout.decode().strip()
    if head != KRYOS_COMMIT:
        must(git('checkout', '-q', '-f', KRYOS_COMMIT, src=src), 'Could not check out Kryos.')

    # what the patch and the new files make of it, put together in a folder of its own
    patch = ROOT / 'runtime' / 'kryos-1.4.1.patch'
    stage = TOOLS / 'kryos-stage'
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir()
    changed = [line.split('\t')[2] for line in
               must(git('apply', '--numstat', str(patch), src=src), 'The patch cannot be read.').decode().splitlines()]
    for name in changed:
        (stage / name).parent.mkdir(parents=True, exist_ok=True)
        (stage / name).write_bytes(must(git('show', '%s:%s' % (KRYOS_COMMIT, name), src=src), 'Kryos has no ' + name))
    env = dict(os.environ, GIT_DIR=str(src / '.git'), GIT_WORK_TREE=str(stage))
    must(git('apply', '--whitespace=nowarn', str(patch), src=src, env=env, cwd=stage),
         'runtime/kryos-1.4.1.patch does not fit Kryos %s.' % KRYOS_COMMIT[:7])
    crate = pathlib.Path('compiler/crates/kryos-stdlib-native')
    for folder in 'src', 'tests':
        for file in sorted((ROOT / 'runtime' / folder).rglob('*')):
            if file.is_file():
                to = stage / crate / folder / file.relative_to(ROOT / 'runtime' / folder)
                to.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, to)
    wanted = {f.relative_to(stage).as_posix(): f.read_bytes() for f in stage.rglob('*') if f.is_file()}

    manifest = src / '.git' / 'knet-files'
    before = manifest.read_text(encoding='utf-8').splitlines() if manifest.is_file() else []
    for name in before:
        if name not in wanted:      # no longer changed by knet: back to what Kryos has
            old = git('show', '%s:%s' % (KRYOS_COMMIT, name), src=src)
            if old.returncode == 0:
                (src / name).write_bytes(old.stdout)
            elif (src / name).is_file():
                (src / name).unlink()
    written = 0
    for name, data in wanted.items():
        to = src / name
        if not to.is_file() or to.read_bytes() != data:
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_bytes(data)
            written += 1
    manifest.write_text('\n'.join(sorted(wanted)) + '\n', encoding='utf-8')
    shutil.rmtree(stage)
    if written:
        say('Kryos sources: %d files changed by knet written.' % written)


def main():
    TOOLS.mkdir(parents=True, exist_ok=True)

    zig = TOOLS / 'zig'
    if not ((zig / 'ziglang' / 'zig.exe').is_file() and (zig / 'ziglang-0.17.1.dist-info' / 'RECORD').is_file()):
        unpack(ZIG, zig)

    wintun = TOOLS / 'wintun' / 'x'
    dll = wintun / 'wintun' / 'bin' / 'amd64' / 'wintun.dll'
    if not (dll.is_file() and sha256(dll) == WINTUN_DLL):
        unpack(WINTUN, wintun)

    download(TRACKERS, TOOLS / 'trackers' / TRACKERS[0])
    kryos()


if __name__ == '__main__':
    main()
