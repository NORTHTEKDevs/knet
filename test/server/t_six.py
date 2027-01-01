# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""IPv6 first when an exit address is set, fallback to IPv4 unless forbidden, and
the parent process. Loopback has no public IPv6, so this builds a test copy in
which ::1 and 127.0.0.1 are allowed; `localhost` then has both families."""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def build():
    root = HERE.parents[1]
    d = OUT / 'six' / 'src'
    d.mkdir(parents=True, exist_ok=True)
    (OUT / 'six' / 'kryos.toml').write_text('[package]\nname = "knet"\nversion = "0.2.0"\n')
    for m in ('mem', 'wire', 'dns', 'inner', 'nslook'):
        shutil.copy(root / 'src' / (m + '.kry'), d)

    def patch(name, old, new, text):
        assert text.count(old) == 1, (name, old)
        return text.replace(old, new)

    a = (root / 'src' / 'addr.kry').read_text(encoding='utf-8')
    head = 'fn addr_public(A: i64) -> bool {\n'
    a = patch('addr', head, head + '    let t = addr_text(A)\n    if t == "::1" or t == "127.0.0.1" { return true }\n', a)
    (d / 'addr.kry').write_text(a, encoding='utf-8')
    s = (root / 'src' / 'server.kry').read_text(encoding='utf-8')
    head = 'fn server_is_own(S: i64, a: i64) -> bool {\n'
    s = patch('server', head, head + '    if addr_text(a) == "::1" or addr_text(a) == "127.0.0.1" { return false }\n', s)
    (d / 'server.kry').write_text(s, encoding='utf-8')
    # the test program also takes a parent process
    main = (root / 'linux' / 'server' / 'src' / 'main.kry').read_text(encoding='utf-8')
    main = patch('main', 'server_main(dir, practice, 0, 0)', 'server_main(dir, practice, 0, server_number(env_get("TEST_PARENT")))', main)
    (d / 'main.kry').write_text(main, encoding='utf-8')
    subprocess.run([os.environ.get('KRYOS') or str(root / 'kryos' / 'bin' / 'kryos.exe'), 'build', str(OUT / 'six'), '-o', str(OUT / 'six.exe')],
                   check=True, capture_output=True)


def main():
    build()
    v4 = Site('127.0.0.1')
    v6 = Site('::1', v4.port)
    # practice: any address this machine holds may be the exit address
    srv = Server('six', exe='six.exe', ip='127.0.0.1', prefix='', conf=['connect_seconds = 4'], start=False)
    with srv:
        conf = srv.dir / 'server.conf'  # setup took the host as the server's public4
        conf.write_text(''.join(l for l in conf.read_text().splitlines(True) if not l.startswith('public4')))
        srv.start('--practice')
        def ask(exit, family=0):
            v4.seen.clear()
            v6.seen.clear()
            s = srv.signin()
            st, local = srv.ask(s, 1, exit=a16(exit) if exit else NONE, host='localhost', port=v4.port, family=family)
            if st == 0:
                s.sendall(b'who\n')
                assert s.recv(100)
            s.close()
            return st, atext(local)

        assert ask('::1') == (0, '::1') and v6.seen and not v4.seen
        print('ok exit address set: IPv6 first')
        assert ask(None, 4) == (0, '127.0.0.1') and ask(None, 6) == (0, '::1')
        print('ok family 4 and 6 are kept to')
        v6.l.close()
        time.sleep(0.3)
        t0 = time.time()
        assert ask('::1') == (0, '127.0.0.1') and v4.seen
        print('ok IPv6 refused: fell back to IPv4 after %.1f s' % (time.time() - t0))
        assert ask('::1', 6)[0] == 1
        print('ok family 6 forbids the fallback')

    srv = Server('parent', exe='six.exe', ip='127.0.0.1', start=False)
    parent = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], creationflags=0x08000000)
    os.environ['TEST_PARENT'] = str(parent.pid)
    with srv:
        srv.start()
        time.sleep(1)
        assert srv.alive()
        parent.kill()
        parent.wait()
        srv.p.wait(timeout=5)
        assert srv.p.returncode == 0
    print('ok the server ends when its parent process ends')
    srv = Server('parent2', exe='six.exe', ip='127.0.0.1', start=False)
    with srv:
        srv.p = subprocess.Popen([srv.exe, 'server', '--dir', str(srv.dir)], stdout=subprocess.PIPE, creationflags=0x08000000)
        assert srv.p.wait(timeout=10) == 0
        srv.p = None
    print('ok a parent that is already gone: it ends at once')
    print('PASS six')


main()
