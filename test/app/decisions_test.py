# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Four small rules: pairing selects when off, removing what is gone succeeds,
no address list for the server's own address, the port check takes the user's
own server. KNET_EXE picks another program."""
import os
import pathlib
import socket
import struct

import lib

if os.environ.get('KNET_EXE'):
    lib.EXE = pathlib.Path(os.environ['KNET_EXE'])


def fetch(port):
    """One plain web request through the proxy."""
    with socket.create_connection(('127.0.0.1', port), 10) as s:
        s.sendall(b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')
        s.settimeout(15)
        return s.recv(12)


lib.reg_clear()
first, second = lib.Server('srv-lead-a'), lib.Server('srv-lead-b')
k = lib.Knet('lead')
try:
    port = lib.free_port()
    k.put('settings', {'check_address': False, 'proxy_port': port, 'choice': 'server'})
    a = k.post('servers/pair', {'code': first.code, 'name': 'First'})
    lib.check(a['chosen'] and k.state()['server']['id'] == a['id'], 'paired while off: it is the chosen one', str(a))

    k.post('connect', {'mode': 'apps'})
    lib.check(k.until('on'), 'on', str(k.state()))
    b = k.post('servers/pair', {'code': second.code, 'name': 'Second'})
    lib.check(not b['chosen'] and k.state()['server']['id'] == a['id'], 'paired while on: the present one stays', str(b))

    lib.check(fetch(port).startswith(b'HTTP/1.1 200'), 'a site through the tunnel')
    got = k.get('addresses')
    lib.check(got['now'] == [] and got['used'] == 0, 'choice "server": nothing is listed or counted', str(got))

    s, v = k.call('POST', 'rules/remove', {'id': 999999})
    lib.check(s == 200 and v == {}, 'removing a rule that is gone succeeds', f'{s} {v}')
    s, v = k.call('POST', 'connections/close', {'id': 999999})
    lib.check(s == 200 and v == {}, 'closing a connection that is gone succeeds', f'{s} {v}')

    # a server configured under an address that is neither private nor known to the tunnel
    k.post('disconnect')
    k.stop()
    cfg = k.dir / 'config.json'
    text = cfg.read_text(encoding='utf-8')
    head, sep, tail = text.partition('"Second"')
    lib.check(sep and '127.0.0.1' in tail, 'the second server is in config.json', text)
    cfg.write_text(head + sep + tail.replace('127.0.0.1', '192.0.2.1', 1), encoding='utf-8')
    k = lib.Knet('lead', fresh=False)
    s, v = k.call('POST', 'tools/ports', {'host': '192.0.2.1'})
    lib.check(s == 200, 'the port check accepts it', f'{s} {v}')
    if s == 200:
        job = lib.wait(lambda: (j := k.get(f'jobs/{v["job"]}'))['state'] != 'running' and j, 40, 0.2)
        lib.check(job and job['state'] == 'failed' and job['says'] == 'That machine did not answer, so nothing is known about its ports.', 'and runs: a machine that is not there is said so', str(job))
    s, v = k.call('POST', 'tools/ports', {'host': '192.0.2.2'})
    job = s == 200 and lib.wait(lambda: (j := k.get(f'jobs/{v["job"]}'))['state'] != 'running' and j, 20, 0.2)
    lib.check(job and job['state'] == 'failed' and 'your own' in job['says'], 'but no other public address', f'{s} {v} {job}')
finally:
    k.stop()
    first.stop()
    second.stop()
    lib.reg_clear()
lib.done()
