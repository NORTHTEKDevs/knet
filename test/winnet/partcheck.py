# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Checks what `winnet.exe part` planned: the command lines of the protected part."""
import re
import sys

t = open(sys.argv[1], encoding='utf-8').read()
names = ['start'] + re.findall(r'^MARK (\S+)', t, re.M)
sec = dict(zip(names, re.split(r'^MARK \S+\n', t, flags=re.M)))
bad = []


def need(c, what):
    if not c:
        bad.append(what)


need(re.search(r'runas .*\\winnet\.exe part 40000 <secret>', sec['launch-missing']), 'missing: our own file as "part"')
need(re.search(r'runas .*\\pf\\knet\\knet\.exe helper 40000 <secret>', sec['launch-ready']), 'ready: the copy as "helper"')
lines = [l for l in sec['install'].splitlines() if l.startswith('PLAN ')]
netsh = [l for l in lines if 'netsh.exe' in l]
need(len(netsh) == 3 and all(re.match(r'PLAN CreateProcessW [a-z]:\\windows\\system32\\netsh\.exe advfirewall firewall ', l, re.I) for l in netsh), 'netsh by its full path, three times')
if len(netsh) == 3:
    rule = r'add rule name=knet dir=in action=block profile=any enable=yes program="[^"]*'
    need(netsh[0].endswith('delete rule name=knet'), 'the old rule is deleted first')
    need(re.search(rule + r'\\out\\winnet\.exe"$', netsh[1]), 'block for the own program')
    need(re.search(rule + r'\\pf\\knet\\knet\.exe"$', netsh[2]), 'block for the copy')
need(any('CreateProcessW' in l and l.endswith('knet.exe helper 40000 <secret>') for l in lines), 'starts the copy as the helper')
# an older helper keeps blocking while the files are replaced
need('knet-helper-quit' not in sec['install'] and 'knet-helper-quit' not in sec['changed'], 'the installer asks no older helper to leave')
need('0011223344' not in t, 'the secret is not printed')
for b in bad:
    print('FAIL', b)
sys.exit(1 if bad else 0)
