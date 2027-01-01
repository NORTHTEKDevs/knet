# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""knet looks for a later version only when that is switched on (one request to the real GitHub)."""
import time
import lib


def asked(k):
    """When knet last asked, as its settings file says. 0 for never."""
    for line in (k.dir / 'config.json').read_text(encoding='utf-8').splitlines():
        if line.startswith('"updates_asked":'):
            return int(line.split(':')[1].rstrip(','))
    return 0


k = lib.Knet('update')
try:
    k.put('settings', {'check_address': False, 'proxy_port': lib.free_port()})
    lib.check(k.get('settings').get('look_for_updates') is False, 'looking for new versions is off at the start', str(k.get('settings')))
    time.sleep(45)      # knet thinks about it every 20 seconds
    lib.check(asked(k) == 0, 'switched off, knet asks nobody', str(asked(k)))
    began = int(time.time())
    k.put('settings', {'look_for_updates': True})
    first = lib.wait(lambda: asked(k) >= began - 5 and asked(k), 60)
    lib.check(bool(first), 'switched on, it asks within a minute, and writes down when', f'{asked(k)} {began}')
    time.sleep(45)
    lib.check(asked(k) == first, 'and not again the same day', f'{asked(k)} {first}')
    k.stop()
    again = lib.Knet('update', fresh=False)
    time.sleep(45)
    lib.check(again.get('settings')['look_for_updates'] is True and asked(again) == first, 'after a restart it is still switched on, and knows when it asked', f'{asked(again)} {first}')
    again.stop()
finally:
    k.stop()
    lib.reg_clear()
lib.done()
