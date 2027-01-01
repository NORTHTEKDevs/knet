# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Bad settings, port taken, missing folder: a sentence and exit code 2. Setup twice: the same code."""
import os, socket, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *

EXE = str(OUT / 'loop.exe')


def run(*args, code=2):
    r = subprocess.run([EXE, *args], capture_output=True, timeout=30, creationflags=0x08000000)
    out = (r.stdout + r.stderr).decode('utf-8', 'replace').strip()
    assert r.returncode == code, (args, r.returncode, out)
    assert 'panic' not in out and 'uncaught' not in out and out, out
    return out


def main():
    with Server('conf', start=False) as srv:
        d, conf = str(srv.dir), srv.dir / 'server.conf'
        good = conf.read_bytes()
        print('ok', run('server', '--dir', d + '-missing'))
        for bad in (b'colour = red', b'signin_seconds = 0', b'waiting = 999999999999999999999', b'waiting = -1',
                    b'connections = many', b'just a line', b'= 5', b'port = 70000', b'prefix = 2001:db8::/20',
                    b'prefix = nonsense', b'public4 = a.b', b'listen = 300.1.1.1', b'host = a b', b'idle_minutes =',
                    b'caf\xc3\xa9 = 1', b'idle_minutes = 1\xff', b'x' * 70000):
            conf.write_bytes(good + bad + b'\n')
            out = run('server', '--dir', d)
            assert out.startswith('knet server: server.conf'), out
        print('ok 17 bad lines, each a sentence and exit 2, the last:', out)
        conf.write_bytes(good + b'\0\xff\xfe' * 5000)
        print('ok', run('server', '--dir', d))
        conf.write_bytes(good + b'# caf\xc3\xa9 \xff\n\n   \n')
        srv.start()
        srv.stop()
        print('ok comments may hold any bytes')
        taken = socket.socket()
        taken.bind(('127.77.0.1', srv.port))
        taken.listen()
        print('ok', run('server', '--dir', d))
        taken.close()
        token = (srv.dir / 'token').read_bytes()
        (srv.dir / 'token').write_bytes(b'short\n')
        print('ok', run('server', '--dir', d))
        print('ok', run('setup', '--dir', d, '--host', '127.77.0.1', '--port', str(srv.port)))
        (srv.dir / 'token').write_bytes(token)
        key = (srv.dir / 'key.pem').read_bytes()
        (srv.dir / 'key.pem').write_bytes(b'not a key')
        print('ok', run('server', '--dir', d))
        (srv.dir / 'key.pem').unlink()
        print('ok', run('setup', '--dir', d, '--host', '127.77.0.1', '--port', '443'))
        (srv.dir / 'key.pem').write_bytes(key)

        conf.write_bytes(good + b'waiting = 7\n# mine\n')
        again = run('setup', '--dir', d, '--host', '127.77.0.1', '--port', str(srv.port), '--prefix', '::ffff:127.77.0.0/112', code=0)
        assert again.split()[-1] == srv.code, 'the code changed'
        text = conf.read_text()
        assert text.count('host =') == 1 and text.count('port =') == 1 and 'waiting = 7' in text and '# mine' in text and 'listen = 127.77.0.1' in text, text
        print('ok setup twice gives the same code and keeps the other lines')
        for args in (['--host', 'a b', '--port', '443'], ['--host', 'x.example', '--port', '0'], ['--host', 'x.example', '--port', 'abc'],
                     ['--host', 'x.example', '--port', '443', '--prefix', '2001:db8::/130'], ['--host', '', '--port', '443']):
            print('ok', run('setup', '--dir', d, *args))
        print('ok', run('setup', '--host', 'x.example', '--port', '443'))
        print('ok', run('server'))
    print('PASS conf')


main()
