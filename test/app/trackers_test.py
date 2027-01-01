# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The real list update (one public download from raw.githubusercontent.com)."""
import lib

k = lib.Knet('trackers')
try:
    k.put('settings', {'check_address': False, 'proxy_port': lib.free_port()})
    before = k.get('rules')['trackers']
    status, body = k.call('POST', 'rules/trackers', {'update': True}, limit=60)
    after = lib.wait(lambda: (t := k.get('rules')['trackers'])['count'] > before['count'] and t, 60)
    lib.check(status == 200 and after and after['count'] > 10000, 'the list is downloaded and loaded', f'{status} {body} {before} {k.get("rules")["trackers"]}')
    k.stop()
    again = lib.Knet('trackers', fresh=False)
    lib.check(again.get('rules')['trackers']['count'] == after['count'], 'the downloaded list is used after a restart', str(again.get('rules')['trackers']))
    again.stop()
finally:
    k.stop()
    lib.reg_clear()
lib.done()
