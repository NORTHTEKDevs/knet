# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""knet's own window against the program itself (build/loop, where 127.77.0.0/16 is the internet). The
window is the real one without a place on the screen (test/window/page), so the pointer and the keys are
the test's. It signs in with the one-time code, every page draws what the program really says, and what
is clicked happens: at the proxy, at the site and in the program."""
import asyncio
import re
import subprocess
import sys
import threading

import lib

sys.path.insert(0, str(lib.ROOT / 'test' / 'window' / 'page'))
import knetpage
import world
from knetpage import expect

PAGES = ['home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings']
lib.EXE = lib.BUILD / 'loop' / 'knet.exe'
check = lib.check
expect.set_options(timeout=15000)
knetpage.patience['act'] = 15.0


def fresh_url(k):
    """A second start writes a new one-time code to url.txt."""
    (k.dir / 'url.txt').unlink()
    subprocess.run([str(lib.EXE)], env=k.env, creationflags=lib.FLAGS, timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return k.url()


async def ask(what, *more):
    return await asyncio.to_thread(what, *more)


async def true(what, seconds=10):
    """lib.wait beside the window, which goes on meanwhile."""
    return await ask(lib.wait, what, seconds)


async def shows(what):
    """An expectation as an answer: '' when it came true."""
    try:
        await what
        return ''
    except AssertionError as e:
        return str(e)


async def walk(k, box):
    browser = knetpage.Browser()
    context = await browser.new_context(viewport={'width': 1180, 'height': 780})
    page = await context.new_page()
    trouble = []
    page.on('pageerror', lambda e: trouble.append(str(e)))
    page.on('response', lambda r, a: a.status >= 400 and trouble.append(f'{a.status} {r.method} {r.url}'))
    big = page.locator('[data-k=big]')
    key = lambda name: page.locator(f'[data-k="{name}"]')
    try:
        await page.goto(await ask(fresh_url, k))
        check(not await shows(expect(big).to_have_attribute('aria-checked', 'false')), 'the window signs in and shows that knet is off')

        # --- choosing and turning on
        await page.click('[data-k="menu:server"]')
        await page.click(f'[data-k="useServer:{box}"]')
        check(await true(lambda: k.state()['server']['id'] == box) and not await shows(expect(page.locator('#main')).to_contain_text('Test box')), 'a server is chosen in the window and shown')
        await big.click()
        check(await true(lambda: k.state()['status'] == 'on', 15), 'the switch turns knet on', (await ask(k.state))['why'])
        check(not (e := await shows(expect(big).to_have_attribute('aria-label', 'knet: On'))), 'and says so', e)

        # --- a program that is connected
        stream = world.Stream(k)
        check(await true(lambda: stream.bytes > 0), 'a program loads something through knet')
        await page.click('[data-k="nav:connections"]')
        row = page.locator('.conn').filter(has_text=world.SITE).first
        check(not (e := await shows(expect(row).to_contain_text('python'))), 'it is in the list, with its name', e)
        host = await row.locator('[data-k=host]').text_content()
        await row.get_by_role('button', name=f'Block {host} next time').click()
        rule = lambda: next((r['action'] for r in k.get('rules')['sites'] if r['match'] == world.SITE), None)
        check(await true(lambda: rule() == 'block') and not stream.over, '"Block next time" makes a rule and leaves this connection alone', await ask(rule))
        had = len(world.came)
        check(await ask(world.fetch, k) is None and len(world.came) == had, 'the next one is refused, and the site hears nothing')
        await row.get_by_role('button', name='Undo').click()
        check(await true(lambda: rule() is None) and await ask(world.fetch, k), '"Undo" takes the rule away and it works again', await ask(rule))
        await row.get_by_role('button', name='Close').click()
        check(await true(lambda: stream.over, 5), '"Close" ends the connection of the program')

        # --- every page, with what the program really says
        for name in PAGES:
            await page.click(f'[data-k="nav:{name}"]')
            await page.wait_for_timeout(1500)
            text = await page.locator('#main').inner_text()
            check(len(text) > 20 and 'did not answer' not in text and not re.search(r'undefined|NaN|null|\{\w+\}', text), f'page {name} draws', text[:300])

        # --- a setting typed and a setting switched
        await page.click('[data-k="nav:settings"]')
        port = await ask(lib.free_port)
        await page.get_by_label('Port for programs', exact=True).fill(str(port))
        await page.keyboard.press('Enter')
        check(await true(lambda: k.get('settings')['proxy_port'] == port and lib.listening(port)), 'another port, typed in the window: the proxy moves there', (await ask(k.get, 'settings'))['proxy_port'])
        k.proxy = port
        check(await ask(world.fetch, k), 'and works there')

        # --- opened again while it is on
        await page.goto(await ask(fresh_url, k))
        check(not (e := await shows(expect(big).to_have_attribute('aria-label', 'knet: On'))), 'closed and opened again it signs in with a new code and shows that knet is on', e)
        await big.click()
        check(await true(lambda: k.state()['status'] == 'off') and not await shows(expect(big).to_have_attribute('aria-checked', 'false')), 'and turns it off', (await ask(k.state))['status'])
        await page.wait_for_timeout(1500)
    finally:
        await context.close()
        await browser.close()
    check(not trouble, 'no question was refused and nothing went wrong in the window', '\n'.join(trouble[:20]))


web = world.web = world.Web((world.SITE, 0), world.Site)
threading.Thread(target=web.serve_forever, daemon=True).start()
server = lib.Server('srv-page')
k = lib.Knet('page')
try:
    k.proxy = lib.free_port()
    k.put('settings', {'check_address': False, 'proxy_port': k.proxy, 'mode': 'apps'})
    box = k.post('servers/pair', {'code': server.code, 'name': 'Test box'})
    asyncio.run(walk(k, box['id']))
finally:
    k.stop()
    server.stop()
    lib.reg_clear()
lib.done()
