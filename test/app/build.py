# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Builds knet.exe and, with 127.77.0.0/16 to 127.80.0.0/16 playing the internet, loop/knet.exe.

    python test/app/build.py [--link <a link.kry to use instead of the one in src>]
"""
import os
import re
import shutil
import subprocess
import sys

import lib

KRYOS = lib.ROOT / 'kryos' / 'bin' / 'kryos.exe'


def pretend_far(path):
    """The tunnel's own TCP and UDP reach nobody on 127.x: 127.77.x to 127.80.x are the internet here."""
    text = path.read_text(encoding='utf-8')
    if 'far_family' not in text:
        return  # the stand-in
    for old, new in (('first == 127 or', '(first == 127 and (far_get8(a + 13) < 77 or far_get8(a + 13) > 80)) or'), ('from == 127 or', '(from == 127 and (far_get8(p + 13) < 77 or far_get8(p + 13) > 80)) or')):
        assert text.count(old) == 1, 'far.kry says it differently now: ' + old
        text = text.replace(old, new)
    path.write_text(text, encoding='utf-8', newline='')


def pretend_tls(path):
    """Questions for a name that go to 1.1.1.1 over TLS go there in the clear: nobody
    here has its certificate. As in test/tunnel/build.sh."""
    text = path.read_text(encoding='utf-8')
    if 'nslook_open' not in text:
        return  # before there was a tunnel
    text = re.sub(r'(?m)^    fn kryos_tls_.*\n|^.*kryos_tls_tune\(h.*\n', '', text)
    text = re.sub(r'kryos_tls_wrap\(c, .*\)$', 'c', text, flags=re.M)
    for old, new in (('kryos_tls_send(', 'kryos_tcp_send('), ('kryos_tls_recv_within(', 'kryos_tcp_recv_within('), ('kryos_tls_close(', 'tcp_close(')):
        text = text.replace(old, new)
    assert 'kryos_tls_' not in text, 'nslook.kry says it differently now'
    path.write_text(text, encoding='utf-8', newline='')


def build(project, out):
    out.parent.mkdir(parents=True, exist_ok=True)
    # KNET_RELEASE=1: the optimised build, through linux/llvm-windows.sh
    command = [str(KRYOS), 'build', str(project), '-o', str(out)]
    if os.environ.get('KNET_RELEASE'):
        command = [shutil.which('bash'), (lib.ROOT / 'linux' / 'llvm-windows.sh').as_posix(), project.as_posix(), out.as_posix()]
    r = subprocess.run(command, capture_output=True, text=True, creationflags=lib.FLAGS)
    if r.returncode != 0 or not out.exists():
        print(r.stdout + r.stderr)
        raise SystemExit(1)
    shutil.rmtree(out.parent / 'ui', ignore_errors=True)
    shutil.copytree(lib.ROOT / 'ui', out.parent / 'ui')
    (out.parent / 'trackers.txt').write_text(''.join(f'0.0.0.0 ads{i}.tracker.test\n' for i in range(500)), encoding='ascii')
    print('built', out)


def relay():
    """relay.exe, for fake_tunnel.py. It hardly ever changes."""
    source, out = lib.HERE / 'relay.kry', lib.BUILD / 'relay.exe'
    if out.exists() and out.stat().st_mtime > source.stat().st_mtime:
        return
    work = lib.BUILD / 'work' / 'relay'
    (work / 'src').mkdir(parents=True, exist_ok=True)
    shutil.copy(source, work / 'src' / 'main.kry')
    shutil.copy(lib.ROOT / 'src' / 'mem.kry', work / 'src' / 'mem.kry')
    (work / 'kryos.toml').write_text('[package]\nname = "relay"\nversion = "1.0.0"\n')
    r = subprocess.run([str(KRYOS), 'build', str(work), '-o', str(out)], capture_output=True, text=True, creationflags=lib.FLAGS)
    if r.returncode != 0 or not out.exists():
        print(r.stdout + r.stderr)
        raise SystemExit(1)
    print('built', out)


def main():
    link = sys.argv[sys.argv.index('--link') + 1] if '--link' in sys.argv else None
    for name, patch in (('', False), ('loop', True)):
        work = lib.BUILD / 'work' / (name or 'plain')
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(lib.ROOT / 'src', work / 'src')
        shutil.copy(lib.ROOT / 'kryos.toml', work / 'kryos.toml')
        if link:
            shutil.copy(link, work / 'src' / 'link.kry')
        if patch:
            subprocess.run([sys.executable, '-I', str(lib.ROOT / 'test' / 'common' / 'patch_addr.py'), str(work / 'src' / 'addr.kry')], check=True)
            pretend_far(work / 'src' / 'far.kry')
            pretend_tls(work / 'src' / 'nslook.kry')
        build(work, lib.BUILD / name / 'knet.exe')


relay()
main()
