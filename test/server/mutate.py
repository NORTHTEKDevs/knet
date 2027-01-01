# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Breaks one thing in a copy of server.kry and expects the named test to fail."""
import pathlib, subprocess, sys
here = pathlib.Path(__file__).resolve().parent
src = (here.parents[1] / 'src' / 'server.kry').read_text(encoding='utf-8')
K = os.environ.get('KRYOS') or str(here.parents[1] / 'kryos' / 'bin' / 'kryos.exe')
CASES = [
    ('own addresses not checked', 'real', '    return not server_is_own(S, a)\n', '    return true\n', 't_refuse.py'),
    ('a signed-in client can still be pushed out', 'loop', '    if ours { write_i64(e, 0) }\n', '    if ours { write_i64(e, number) }\n', 't_strangers.py race'),
    ('own name server on any port', 'loop', 'if len(host) == 0 or port == 0 { 53 }', 'if port == 0 { 53 }', 't_basic.py'),
    ('UDP replies from anybody', 'loop', '            if known {\n', '            if true {\n', 't_basic.py'),
    ('exit address not checked', 'loop', '    return bits > 0 and addr_in(exit, S + 208, bits)\n', '    return true\n', 't_basic.py'),
]
for what, v, old, new, test in CASES:
    assert src.count(old) == 1, what
    d = here / 'out' / v
    (d / 'src' / 'server.kry').write_text(src.replace(old, new), encoding='utf-8', newline='')
    subprocess.run([K, 'build', str(d), '-o', str(here / 'out' / (v + '.exe'))], check=True, capture_output=True)
    r = subprocess.run([sys.executable, '-I', *[str(here / test.split()[0])], *test.split()[1:]], capture_output=True, text=True, timeout=900)
    last = [l for l in (r.stdout + r.stderr).splitlines() if 'Error' in l][-1:]
    print(('ok, fails as it should:' if r.returncode else 'NOT CAUGHT:'), what, last, flush=True)
    (d / 'src' / 'server.kry').write_text(src, encoding='utf-8', newline='')
    subprocess.run([K, 'build', str(d), '-o', str(here / 'out' / (v + '.exe'))], check=True, capture_output=True)
