# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# knet's window against design/mock.mjs.  python test/ui/test_ui.py [name ...]
# The window is the real one without its frame on the screen (test/window/pane, build it with
# test/window/pane/run.sh first). KNET_PAGE=edge runs the same tests on the web page it was made after.
import asyncio, contextlib, json, os, re, subprocess, sys, time, traceback, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EDGE = os.environ.get('KNET_PAGE') == 'edge'
if EDGE:
    from playwright.async_api import async_playwright, expect
else:
    sys.path.insert(0, os.path.join(ROOT, 'test', 'window', 'page'))
    from knetpage import Browser, expect
SIZES = [(1180, 780), (900, 600)]
WORKERS = int(os.environ.get('KNET_WORKERS', 3))
# What is right shows at once. The first try does not wait long for the rest; the second one waits
# long enough for a PC that is busy with something else.
ROOM = {'expect': 8000, 'act': 12000}
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# Text that is cut without saying so, or things that stick out of the window.
BROKEN = """() => {
  const bad = [], m = document.querySelector('#main');
  if (m.scrollWidth > m.clientWidth) bad.push('page scrolls sideways');
  if (document.querySelector('.home') && m.scrollHeight > m.clientHeight) bad.push('home scrolls by ' + (m.scrollHeight - m.clientHeight) + ': ' + [...document.querySelectorAll('.home > *, .home > .col > *, .hero > *, .addr > *, .lower > *, .panel > *')].map((e) => e.className + ' ' + Math.round(e.getBoundingClientRect().height)).join(', '));
  for (const e of document.querySelectorAll('#app *')) {
    if (e.closest('svg') || e.matches('input, select, .rows, .page, #main, table, caption') || e.closest('caption')) continue;
    const s = getComputedStyle(e), r = e.getBoundingClientRect();
    if (!r.width) continue;
    if (r.right > innerWidth + 1 || r.left < -1) bad.push('outside: ' + e.className + ' ' + e.textContent.slice(0, 40));
    if (e.scrollWidth > e.clientWidth + 1 && s.overflowX !== 'visible' && s.textOverflow !== 'ellipsis' && !e.matches('.v6 i, .lbl'))
      bad.push('cut: ' + e.className + ' ' + e.textContent.slice(0, 40));
  }
  const boxes = [...document.querySelectorAll('.home > *')].map((e) => [e.className, e.getBoundingClientRect()]).filter((b) => b[1].height);
  if (innerWidth < 1440) for (let i = 1; i < boxes.length; i++) if (boxes[i][1].top < boxes[i - 1][1].bottom - 1) bad.push('overlap: ' + boxes[i - 1][0] + ' / ' + boxes[i][0]);
  const low = document.querySelector('.lower');
  const keys = document.querySelector('.keys')?.getBoundingClientRect();
  if (low) for (const c of low.querySelectorAll('.panel, .detail')) if (c.getBoundingClientRect().bottom > (keys?.height ? keys.top : innerHeight) + 1) bad.push('lower runs into the hint line: ' + c.className);
  // Words that are painted outside their own box, and boxes in one row that lie on each other.
  const clips = (e) => getComputedStyle(e).overflowX !== 'visible' || getComputedStyle(e).overflowY !== 'visible';
  const walker = document.createTreeWalker(document.querySelector('#app'), NodeFilter.SHOW_TEXT), range = document.createRange();
  for (let n; (n = walker.nextNode());) {
    let box = n.parentElement;
    if (!n.data.trim() || box.closest('svg, select, caption')) continue;
    while (box && !clips(box) && getComputedStyle(box).display === 'inline') box = box.parentElement;
    if (clips(box)) continue;
    range.selectNodeContents(n);
    const r = box.getBoundingClientRect();
    for (const t of range.getClientRects()) if (t.width && (t.right > r.right + 1.5 || t.left < r.left - 1.5)) { bad.push('spills: ' + box.className + ' ' + n.data.slice(0, 40)); break; }
  }
  for (const row of document.querySelectorAll('#app *')) {
    const s = getComputedStyle(row);
    if (!/flex|grid/.test(s.display) || row.closest('svg, .plot, .v6')) continue;
    const kids = [...row.children].filter((k) => !/absolute|fixed|sticky/.test(getComputedStyle(k).position)).map((k) => [k, k.getBoundingClientRect()]).filter((k) => k[1].width && k[1].height);
    for (let i = 0; i < kids.length; i++) for (let j = i + 1; j < kids.length; j++) {
      const a = kids[i][1], b = kids[j][1];
      if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1.5 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1.5) bad.push('on each other: ' + kids[i][0].className + ' / ' + kids[j][0].className + ' ' + row.textContent.slice(0, 40));
    }
  }
  return bad.slice(0, 6);
}"""


class Mock:
    def __init__(self):
        self.proc = subprocess.Popen(['node', os.path.join(ROOT, 'design', 'mock.mjs')], stdout=subprocess.PIPE, text=True)
        self.base = self.proc.stdout.readline().split('#')[0]

    def see(self):
        return json.load(urllib.request.urlopen(self.base + 'mock/see'))


class Page:
    def __init__(self, browser, mock, size):
        self.browser, self.mock, self.size, self.errors = browser, mock, size, []

    async def make(self, **how):
        self.context = await self.browser.new_context(**how)
        self.context.set_default_timeout(ROOM['act'])
        self.p = await self.context.new_page()
        return self.p

    async def open(self, scenario):
        p = await self.make(viewport={'width': self.size[0], 'height': self.size[1]}, permissions=['clipboard-read', 'clipboard-write'])
        p.on('console', lambda m: m.type in ('error', 'warning') and self.errors.append(m.text))
        p.on('pageerror', lambda e: self.errors.append(str(e)))
        await p.goto(f'{self.mock.base}?scenario={scenario}#c=mock')
        await expect(p.locator('#say')).to_be_visible()
        if scenario != 'slow':
            await expect(p.locator('.lower .panel, .lower .soon').first).to_be_attached()
        return p

    # Answers a check still holds back are let go first.
    async def close(self):
        for page in self.context.pages:
            await page.unroute_all(behavior='ignoreErrors')
        await self.context.close()

    def k(self, key):
        return self.p.locator(f'#main [data-k="{key}"]')

    # The same country can stand in the open list and on Home itself.
    def m(self, key):
        return self.p.locator(f'.menu [data-k="{key}"]')

    async def nav(self, page):
        await self.p.click(f'[data-k="nav:{page}"]')

    async def sound(self, what):
        bad = await self.p.evaluate(BROKEN)
        assert not bad, f'{what} at {self.size}: {bad}'


async def choose(t, menu, what):
    await t.k('menu:' + menu).click()
    await expect(t.p.locator('.menu')).to_be_visible()
    if what:
        await t.k(f'{menu}:{what}').click()


async def says(t, start):
    await expect(t.p.locator('#say')).to_contain_text(start, use_inner_text=True)


# ---------- every state, both sizes ----------
# scenario: phase, what the screen says, the switch (position, word), the buttons under it,
# and three things that must not stand anywhere on the page.
TRY, STOP = 'connect:', 'disconnect:'
NOT_ON = ['You are not protected', 'Tunnel down', 'still trying']
STATES = {
    # The free servers: what most people ever see.
    'first': ('off', 'Off Press the switch, and a few seconds later sites see another country instead of your home.', False, 'Off', [], ['Protected:', 'still trying', 'Nothing goes around']),
    'free-off': ('off', 'Off Sites see your home address. Turn on, and they see another country instead.', False, 'Off', [], ['Protected:', 'your server', 'rent']),
    'free-chosen': ('off', 'Off Sites see your home address. Turn on, and they see the Netherlands instead.', False, 'Off', [], ['Protected:', 'your server', 'rent']),
    'free-none': ('off', 'Off There is no free server in Sweden right now. Turn on, and knet takes the fastest one.', False, 'Off', [], ['Protected:', 'they see Sweden', 'Riseup']),
    'free-volunteer-off': ('off', 'Off Sites see your home address. Turn on, and they see Japan instead.', False, 'Off', [], ['Protected:', 'Riseup', 'rent']),
    'free-everything-off': ('off', 'Off Sites see your home address. Turn on, and they see another country instead.', False, 'Off', [], ['Protected:', 'your server', 'rent']),
    'free-loading': ('off', 'Off Sites see your home address.', False, 'Off', [], ['Protected:', 'could not', 'undefined']),
    'free-failed': ('off', 'Off Sites see your home address.', False, 'Off', [], ['Protected:', 'undefined', 'NaN']),
    'free-old': ('off', 'Off Sites see your home address.', False, 'Off', [], ['Protected:', 'undefined', 'NaN']),
    'free-half': ('off', 'Off Sites see your home address.', False, 'Off', [], ['Protected:', 'undefined', 'NaN']),
    'free-many': ('off', 'Off Sites see your home address.', False, 'Off', [], ['Protected:', 'undefined', 'NaN']),
    'free-connecting': ('connecting', 'Connecting The free server in Amsterdam did not answer. Trying another one there.', True, 'Connecting', [STOP], ['Protected:', 'Nothing goes around', 'Tunnel down']),
    'free': ('on', 'Netherlands Amsterdam, 0.2 seconds away Browsers and most apps go out from there. Everything else goes straight from home.', True, 'On', [], NOT_ON + ['your server', 'rent', 'Finland']),
    'free-nl': ('on', 'Netherlands Amsterdam, 0.2 seconds away', True, 'On', [], NOT_ON + ['your server', 'rent', 'Finland']),
    'free-apps': ('on', 'Only programs you set up go out from there. Everything else goes straight from home.', True, 'On', [], NOT_ON + ['Browsers and most apps go']),
    'free-everything': ('on', 'Everything on this PC goes out from there, except your home network and 2 things you send direct.', True, 'On', [], NOT_ON + ['Everything else goes straight']),
    'free-elsewhere': ('on', 'France Paris, 0.2 seconds away No server in the Netherlands answered, so knet took France.', True, 'On', ['land:NL'], NOT_ON + ['See the Netherlands']),
    'free-volunteer': ('on', "Japan A volunteer's computer, 0.2 seconds away", True, 'On', [], NOT_ON + ['Riseup', 'your server']),
    'free-university': ('on', 'Japan A computer of the University of Tsukuba, 0.2 seconds away', True, 'On', [], NOT_ON + ['Riseup', "A volunteer's"]),
    'free-looking': ('on', 'Netherlands Amsterdam', True, 'On', [], NOT_ON + ['that others use too']),
    'free-unchecked': ('on', 'Netherlands for 6 min Amsterdam', True, 'On', [], NOT_ON + ['that others use too']),
    'free-placed': ('on', 'Netherlands Amsterdam', True, 'On', [], NOT_ON + ['An address in the Netherlands']),
    'free-alone': ('on', "Sweden A volunteer's computer", True, 'On', [], NOT_ON + ['Riseup']),
    'free-timer': ('on', 'Netherlands Amsterdam', True, 'On', [], NOT_ON),
    'free-moving': ('switching', 'Switching Changing to another free server. Nothing that went through knet goes around it meanwhile.', True, 'Switching', [STOP], ['You are not protected', 'Everything goes straight', 'Protected:']),
    'free-trying': ('trying', 'Not connected yet No free server answered. This network may not let them through. knet keeps trying. Until then this PC uses its normal connection.', True, 'Trying', [STOP, 'go:servers'], ['Tunnel down', 'Nothing goes around', 'still trying']),
    'free-offline': ('trying', 'Not connected yet This PC is not on a network. knet goes on as soon as it is.', True, 'Trying', [STOP, 'go:servers'], ['Tunnel down', 'Nothing goes around', 'uses its normal connection']),
    'free-lost': ('down', 'Tunnel down Browsers cannot load pages. Other programs go direct. The free server in Amsterdam stopped answering.', True, 'Tunnel down', [TRY, STOP], ['Protected:', 'You are not protected', 'still trying']),
    'free-blocked': ('blocked', 'Internet blocked The kill switch lets nothing leave until the tunnel is back, except your home network and 2 things you send direct. The free server in Amsterdam stopped answering.', True, 'Blocked', [TRY, STOP], ['Everything goes straight', 'Protected:', 'Nothing goes around']),
    'free-break': ('break', 'Paused Back on by itself in', False, 'Paused', ['connect:', 'disconnect:'], ['Protected:', 'Nothing goes around', 'still trying']),
    # A server the user rents, a file of another service, this PC.
    'off': ('off', 'Off Sites and your provider see your home connection.', False, 'Off', [], ['Protected:', 'Nothing goes around', 'still trying']),
    'trial-over': ('off', 'Off The minute was over without Keep, so knet turned itself off.', False, 'Off', [], ['Protected:', 'Does your internet work', 'still trying']),
    'connecting': ('connecting', 'Connecting Reaching Helsinki. You are not protected yet.', True, 'Connecting', [STOP], ['Protected:', 'Nothing goes around', 'Tunnel down']),
    'asking': ('asking', 'Windows is asking for your approval.', True, 'Waiting', [STOP], ['Protected:', 'Nothing goes around', 'Program Files']),
    'asking-first': ('asking', 'Windows asks once; knet then puts its protected part in Program Files.', True, 'Waiting', [STOP], ['Protected:', 'another version', 'Nothing goes around']),
    'asking-other': ('asking', 'from another version. Windows asks before it is replaced. If you did not update knet, choose No.', True, 'Waiting', [STOP], ['Protected:', 'Windows asks once', 'Nothing goes around']),
    'switching': ('switching', 'Switching Nothing that went through knet goes around it meanwhile.', True, 'Switching', [STOP], ['You are not protected', 'Everything goes straight', 'Protected:']),
    'on': ('on', 'Browsers and most apps go through Helsinki', True, 'On', [], NOT_ON),
    'apps': ('on', 'Only programs you set up', True, 'On', [], NOT_ON),
    'everything': ('on', 'Protected Everything goes through Helsinki', True, 'On', [], NOT_ON),
    'ways': ('on', 'Netherlands 0.1 seconds away Browsers and most apps go out from there. Everything else goes straight from home.', True, 'On', [], NOT_ON + ['your server', "the server's own", 'rented']),
    'ways-mute': ('on', 'Nothing gets through Netherlands lets knet in, but nothing gets through it. Choose another server, or wait: knet keeps looking.', True, 'On', [], ['Protected:', 'Tunnel down', 'still trying', 'go out from there']),
    'ways-off': ('off', 'Off Sites and your provider', False, 'Off', [], ['Protected:', 'Nothing goes around', 'still trying']),
    'timer': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'practice': ('on', 'On for practice', True, 'On', [], ['Protected:', 'Tunnel down', 'still trying']),
    'local': ('on', 'Every program goes through knet. Sites still see your home connection.', True, 'On', [], ['Protected:', 'Nothing goes around', 'obody sees']),
    'empty': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'many': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'slow': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'hostile': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'long': ('on', 'Browsers protected', True, 'On', [], NOT_ON),
    'bare': ('off', 'Off Sites and your provider see your home connection.', False, 'Off', [], ['Protected:', 'undefined', 'NaN']),
    'blocked': ('blocked', 'The kill switch lets nothing leave until the tunnel is back, except your home network and 2 things you send direct.', True, 'Blocked', [TRY, STOP], ['Everything goes straight', 'Protected:', 'Nothing goes around']),
    'local-offline': ('blocked', 'There is no network.', True, 'Blocked', [TRY, STOP], ['until the tunnel is back, except', 'your server and how much', 'Everything goes straight']),
    'leftover': ('leftover', 'knet was ended while it was protecting this PC, so the internet is blocked.', False, 'Blocked', [TRY, 'restore:'], ['Off.', 'Everything goes straight', 'Nothing goes around']),
    'lost': ('down', 'Tunnel down Browsers cannot load pages.', True, 'Tunnel down', [TRY, STOP], ['Protected:', 'You are not protected', 'still trying']),
    'lost-apps': ('down', 'Tunnel down Programs that use knet cannot connect.', True, 'Tunnel down', [TRY, STOP], ['Protected:', 'browsers cannot load', 'still trying']),
    'lost-everything': ('down', 'Tunnel down What goes through knet cannot connect.', True, 'Tunnel down', [TRY, STOP], ['Protected:', 'browsers cannot load', 'still trying']),
    'refused': ('refused', 'You did not approve', False, 'Off', [TRY, 'connectBrowsers:'], ['Protected:', 'Tunnel down', 'still trying']),
    'trying': ('trying', 'Not connected yet Helsinki did not answer in 10 seconds. Check that it is running. Still trying. Until then this PC uses its normal connection.', True, 'Trying', [STOP, 'go:servers'], ['Tunnel down', 'Nothing goes around', 'Protected:']),
    'unreachable': ('trying', 'did not answer in 10 seconds', True, 'Trying', [STOP, 'go:servers'], ['Tunnel down', 'Nothing goes around', 'Protected:']),
    'failed': ('failed', 'Another program uses port 1080.', False, 'Off', [TRY, 'go:servers'], ['still trying', 'Tunnel down', 'Nothing goes around']),
    'helper-stopped': ('failed', 'The Windows part of knet stopped', True, 'Not working', [TRY, 'go:servers', STOP], ['still trying', 'Tunnel down', 'Nothing goes around']),
    'proxy-changed': ('failed', 'Windows no longer sends the browsers through knet.', True, 'Not working', [TRY, 'go:servers', STOP], ['browsers cannot load', 'Nothing goes around', 'Protected:']),
    'break': ('break', 'Paused Back on by itself in 14:', False, 'Paused', ['connect:', 'disconnect:'], ['Protected:', 'Nothing goes around', 'still trying']),
    'approve': ('off', 'Off Sites and your provider', False, 'Off', [], ['Protected:', 'Nothing goes around', 'still trying']),
    'new-network': ('off', 'Off Sites and your provider', False, 'Off', [], ['Protected:', 'Nothing goes around', 'still trying']),
}


async def state(t, name):
    phase, sentence, on, word, buttons, never = STATES[name]
    p = await t.open(name)
    await expect(p.locator('.hero .words')).to_contain_text(sentence, use_inner_text=True)
    await expect(p.locator('.big')).to_have_attribute('aria-checked', str(on).lower())
    await expect(p.locator('.big')).to_have_attribute('aria-label', 'knet: ' + word)
    got = await p.evaluate("() => [...document.querySelectorAll('.hero .acts button')].map((b) => b.dataset.k)")
    assert got == buttons, f'buttons {got}, not {buttons}'
    await p.wait_for_timeout(300)
    text = await p.locator('#app').inner_text()
    head = (await p.locator('.word').inner_text()).strip()
    for claim in never:
        if claim == 'Protected:':
            assert not head.lower().endswith('protected'), head
        elif claim == 'Off.':
            assert head != 'Off'
        else:
            assert claim.lower() not in text.lower(), f'the page says "{claim}"'
    await expect(p.locator('#app')).to_have_attribute('data-phase', phase)
    await t.sound(name)


async def state_gone(t):
    await t.open('on')
    await t.p.evaluate("() => fetch('/mock/set?scenario=gone')")
    # three good answers, then two missing ones: about 6 s, more on a busy PC
    await expect(t.p.locator('#say')).to_contain_text('cannot tell whether you are protected', timeout=30000)
    await expect(t.p.locator('#app')).to_have_attribute('data-phase', 'gone')
    await expect(t.p.locator('.addr')).to_contain_text('The last address knet made')
    await expect(t.p.locator('.big')).to_be_disabled()
    await t.sound('gone')
    await t.nav('servers')
    await expect(t.p.locator('.lost')).to_contain_text('knet is not answering')
    t.errors = [e for e in t.errors if 'ERR_EMPTY_RESPONSE' not in e]


# ---------- every page, both sizes ----------
async def pages(t):
    await t.open('hostile')
    for name in ['connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings']:
        await t.nav(name)
        await expect(t.p.locator(f'.page h1')).to_be_visible()
        await t.p.wait_for_timeout(250)
        await t.sound(name)
    await t.nav('home')
    for station in ['laptop', 'provider', 'server', 'site']:
        await t.k(f'st:{station}').click()
        await expect(t.p.locator('.who')).to_contain_text('Who can see what')
        await t.sound('station ' + station)
    await t.p.keyboard.press('Escape')
    await t.p.locator('.lrow').first.click()
    await t.sound('connection picked')
    await t.k('subject:program|' + await t.p.evaluate("() => document.querySelector('.detail [data-act=subject]').dataset.arg.slice(8)")).click()
    await t.sound('program picked')


# ---------- the twelve things ----------
async def t01_on_off(t):
    p = await t.open('off')
    await p.click('.big')
    await says(t, 'Browsers protected')
    await t.nav('rules')
    await p.click('.power')
    await expect(p.locator('.power b')).to_have_text('Off')
    await p.click('.power')
    await expect(p.locator('.power b')).to_have_text('On')


async def t02_protected(t):
    p = await t.open('everything')
    await says(t, 'except your home network and 2 things you send direct.')
    await expect(p.locator('.legend')).to_contain_text('Your home network and 2 things you send direct go straight from home')


async def t03_what_goes(t):
    p = await t.open('on')
    await choose(t, 'mode', None)
    await expect(t.k('mode:everything')).to_contain_text('All traffic of every program')
    await t.sound('mode menu')
    await t.k('mode:everything').click()
    await says(t, 'Protected Everything')
    await expect(p.locator('.menu')).to_have_count(0)
    await choose(t, 'mode', 'apps')
    await says(t, 'Only programs you set up')
    await choose(t, 'mode', None)
    await t.k('how:').click()
    await t.k('copy:127.0.0.1:1080').click()
    assert await p.evaluate('navigator.clipboard.readText()') == '127.0.0.1:1080'
    await t.sound('how to set up')


async def t04_new_address(t):
    p = await t.open('on')
    old = await p.locator('.addr .v6').get_attribute('aria-label')
    kept = await p.evaluate("() => { window.first = document.querySelector('.addr .v6 i'); return 1 }")
    await t.k('newAddress:').click()
    await expect(p.locator('.addr .v6')).not_to_have_attribute('aria-label', old)
    assert kept and await p.evaluate("window.first === document.querySelector('.addr .v6 i')"), 'the network half was redrawn'
    assert await p.locator('.addr .v6 i.roll').count() > 0, 'nothing rolled'
    assert await p.locator('.addr .v6 b:not(.own) i.roll').count() == 0


async def t05_when(t):
    p = await t.open('on')
    await choose(t, 'choice', 'connection')
    await expect(t.k('menu:choice')).to_contain_text('Per connection')
    await choose(t, 'choice', 'timer')
    await t.sound('timer menu')
    await expect(p.locator('.addr .lab')).to_contain_text('New one in')
    box = t.k('minutes')
    await box.fill('3')
    await box.press('Enter')
    await expect(t.k('menu:choice')).to_contain_text('Every 3 min')
    assert t.mock.see()['settings']['minutes'] == 3


async def t06_with_and_without(t):
    p = await t.open('on')
    await expect(p.locator('.addr')).to_contain_text('Without knet they would see 2001:db8:77:1')
    await expect(p.locator('.addr')).to_contain_text('(IPv4 only) sees 203.0.113.24')
    await t.k('go:addresses').click()
    await expect(p.locator('.cmp')).to_contain_text('198.51.100.7')
    await expect(p.locator('.page')).to_contain_text('In use now')


async def t07_connections(t):
    p = await t.open('on')
    await t.nav('connections')
    row = p.locator('.conn').filter(has=p.locator('.via.tunnel')).first
    rid = await row.get_attribute('data-row')
    row = p.locator(f'.conn[data-row="{rid}"]')
    host = await row.locator('[data-k=host]').text_content()
    await row.get_by_role('button', name=f'Send {host} direct next time').click()
    await expect(row).to_contain_text('This connection: tunnel. Next time: direct')
    await t.sound('after direct')
    await t.nav('addresses')
    await expect(p.locator('.page table').last.locator('tr').filter(has_text=host)).to_contain_text('Next time: direct')
    await t.nav('connections')
    await row.get_by_role('button', name='Undo').click()
    await expect(row).not_to_contain_text('Next time')
    await row.get_by_role('button', name=f'Block {host} next time').click()
    await expect(row).to_contain_text('Next time: blocked')
    await row.get_by_role('button', name='Close').click()
    await expect(row).to_have_count(0)
    steam = p.locator('.conn').filter(has_text='Steam').first
    await steam.get_by_role('button', name='through the tunnel next time').click()
    await expect(p.locator('#toast')).to_contain_text('Steam has its own rule')
    await row.page.locator('.conn [data-k=prog]').first.click()
    button = p.locator('.detail [data-act=sure]')
    n = int((await button.text_content()).split()[1])
    before = t.mock.see()['open']
    await button.click()
    await p.locator('.detail [data-act=closeOf]').click()
    await expect(p.locator('.hint')).to_contain_text(f'{before - n} shown')
    await t.k('q').fill('example.org')
    await expect(p.locator('.conn').first).to_contain_text('example.org')
    await t.k('q').fill('')
    await t.k('f:blocked').click()
    await expect(p.locator('.conn').first).to_contain_text('Blocked')
    await t.k('f:open').click()
    await t.k('closeAll:').click()
    await expect(t.k('closeAll:')).to_have_text('Click again to close all')
    await t.k('closeAll:').click()
    await expect(p.locator('.empty')).to_contain_text('No connections yet')


async def t08_servers(t):
    p = await t.open('on')
    await t.nav('servers')
    await t.k('addServer:code').click()
    await t.k('code').fill('knet1.wrong')
    await t.k('code').press('Enter')
    await expect(p.get_by_role('alert')).to_contain_text('That code does not work')
    await t.sound('wrong code')
    t.errors = [e for e in t.errors if 'status of 400' not in e]
    await t.k('code').fill('knet1.' + 'A' * 90)
    await t.k('name').fill('Oslo')
    await t.k('code').press('Enter')
    await expect(p.locator('.item').filter(has_text='Oslo')).to_be_visible()
    oslo = p.locator('.item').filter(has_text='Oslo')
    await oslo.get_by_role('button', name='Test').click()
    await expect(oslo).to_contain_text('It answered in 41 ms')
    await oslo.get_by_role('button', name='Use').click()
    await expect(oslo).to_contain_text('In use')
    await oslo.get_by_role('button', name='Rename').click()
    await t.k('rename').fill('Oslo two')
    await t.k('rename').press('Enter')
    two = p.locator('.item').filter(has_text='Oslo two')
    await two.get_by_role('button', name='Remove').click()
    await two.get_by_role('button', name='Click again to remove').click()
    await expect(two).to_have_count(0)
    await t.k('addServer:install').click()
    await t.k('host').fill('new.example.net')
    await t.k('install:').click()
    await expect(p.locator('.steps')).to_contain_text('The window is open. Follow it, then come back here.')
    assert t.mock.see()['installed'] == {'host': 'new.example.net', 'user': 'root', 'port': 22}
    await t.sound('install')


async def t09_rules(t):
    p = await t.open('on')
    await t.nav('rules')
    sites = p.locator('section[data-k=site]')
    await sites.locator('[data-k=new]').fill('video.example.org')
    await sites.locator('[data-k=sel]').select_option('block')
    await sites.locator('[data-k=new]').press('Enter')
    item = sites.locator('.item').filter(has_text='video.example.org')
    await expect(item.get_by_role('button', name='Block', exact=True)).to_have_attribute('aria-pressed', 'true')
    await expect(sites.locator('[data-k=new]')).to_have_value('')
    await item.get_by_role('button', name='Tunnel').click()
    await expect(item.get_by_role('button', name='Tunnel')).to_have_attribute('aria-pressed', 'true')
    await item.get_by_role('button', name='Remove').click()
    await expect(item).to_have_count(0)
    program = p.locator('section[data-k=program] .item').filter(has_text='chrome')
    await program.get_by_role('button', name='Direct').click()
    await expect(program.get_by_role('button', name='Direct')).to_have_attribute('aria-pressed', 'true')
    await p.get_by_role('switch', name='Block known trackers').click()
    await expect(p.get_by_role('switch', name='Block known trackers')).to_have_attribute('aria-checked', 'false')
    assert t.mock.see()['rules']['trackers']['on'] is False


async def t10_tools(t):
    p = await t.open('on')
    await t.nav('tools')
    for name, want in [('leaks', 'No leak found'), ('speed', '77% of your download speed'), ('addresses', 'saw these 5'), ('devices', 'Router'),
                       ('ports', 'Remote sign-in'), ('dns', '203.0.113.80'), ('trace', 'No answer'), ('ping', '31 ms')]:
        await t.k(f'tool:{name}').click()
        await expect(p.locator('.out')).to_contain_text('Not checked yet')
        if await t.k('target').count():
            await t.k('target').fill('example.com')
        await t.k('go').click()
        await expect(p.locator('.out')).to_contain_text(want)
        await t.sound('tool ' + name)
    await t.k('target').fill('fail.example.com')
    await t.k('go').click()
    await expect(p.locator('.out progress')).to_be_visible()
    await expect(p.locator('.out [role=alert]')).to_contain_text('did not answer')
    await t.k('go').click()
    await t.k('stop').click()
    await expect(p.locator('.out')).to_contain_text('Not checked yet')


async def t11_settings(t):
    p = await t.open('on')
    await t.nav('settings')
    await p.get_by_role('switch', name='Kill switch').click()
    await expect(p.get_by_role('switch', name='Kill switch')).to_have_attribute('aria-checked', 'false')
    await p.get_by_label('Home network', exact=True).select_option('block')
    await p.get_by_label('Port for programs', exact=True).fill('2090')
    await p.get_by_label('Port for programs', exact=True).press('Enter')
    await p.get_by_label('Spare addresses on this PC', exact=True).fill('999')
    await p.get_by_label('Spare addresses on this PC', exact=True).press('Enter')
    await expect(p.get_by_label('Spare addresses on this PC', exact=True)).to_have_value('64')
    await p.get_by_label('Who looks up site names', exact=True).select_option('other')
    await p.get_by_label('Address that looks up names').fill('149.112.112.112')
    await p.get_by_label('Address that looks up names').press('Enter')
    await p.wait_for_timeout(1300)
    s = t.mock.see()['settings']
    assert s['dns'] == '149.112.112.112', s
    assert (s['kill_switch'], s['lan'], s['proxy_port'], s['laptop_addresses']) == (False, 'block', 2090, 64), s


async def t11_new_versions(t):
    """Looking for new versions is off at the start; the switch tells knet."""
    p = await t.open('on')
    await t.nav('settings')
    switch = p.get_by_role('switch', name='Look for new versions')
    await expect(switch).to_have_attribute('aria-checked', 'false')
    await expect(p.locator('.page')).to_contain_text('Asks GitHub once a day.')
    await switch.click()
    await expect(switch).to_have_attribute('aria-checked', 'true')
    await p.wait_for_timeout(1300)
    assert t.mock.see()['settings']['look_for_updates'] is True, t.mock.see()['settings']


async def t12_events(t):
    p = await t.open('on')
    await t.nav('events')
    await expect(p.locator('.page')).to_contain_text('The tunnel is up.')
    await p.click('.power')
    await expect(p.locator('.page')).to_contain_text('knet is off.')
    assert 'example' not in await p.locator('.page').inner_text()


# ---------- the poll leaves you alone; names are text; no mouse needed ----------
async def survives_poll(t):
    p = await t.open('many')
    await p.click('[data-k="menu:server"]')
    await p.evaluate("() => { window.menu = document.querySelector('.menu'); window.f = document.activeElement }")
    await p.wait_for_timeout(2300)
    assert await p.evaluate("window.menu === document.querySelector('.menu') && window.f === document.activeElement && window.f.isConnected"), 'the menu did not survive'
    await p.keyboard.press('Escape')
    await t.nav('connections')
    await expect(p.locator('.conn')).to_have_count(200)
    await p.evaluate("() => { const r = document.querySelector('#rows'); r.scrollTop = 900; const row = r.children[30]; window.row = row; window.f = row.querySelector('[data-act=ruleSite]'); window.f.focus({preventScroll: true}); window.text = row.querySelector('[data-k=moved]').textContent; window.top0 = r.scrollTop }")
    await p.wait_for_timeout(2600)
    got = await p.evaluate("() => [document.querySelector('#rows').scrollTop === window.top0, document.activeElement === window.f, window.row === document.querySelector('#rows').children[30], window.text !== window.row.querySelector('[data-k=moved]').textContent]")
    assert got == [True] * 4, f'scroll, focus, row, numbers changed: {got}'
    await t.nav('rules')
    box = p.locator('section[data-k=site] [data-k=new]')
    await box.press_sequentially('half typed')
    await p.wait_for_timeout(2200)
    await expect(box).to_be_focused()
    await expect(box).to_have_value('half typed')


async def hostile_names(t):
    p = await t.open('hostile')
    await t.nav('connections')
    await expect(p.locator('#rows')).to_contain_text('<img src=x onerror="window.pwned=1">.example')
    await expect(p.locator('#rows')).to_contain_text('<b>bold</b>.exe')
    for page in ['home', 'rules', 'servers', 'addresses']:
        await t.nav(page)
        await p.wait_for_timeout(300)
        assert await p.evaluate("!window.pwned && !document.querySelector('#main img, #main script, #main b b, #main i i')"), page
    assert '\u202e' not in await p.locator('#app').inner_text()


async def keyboard_only(t):
    p = await t.open('on')
    key = p.keyboard.press

    async def tab_to(k):
        for _ in range(80):
            if await p.evaluate('document.activeElement.dataset.k') == k:
                return
            await key('Tab')
        raise AssertionError('Tab never reached ' + k)

    await key('Control+Enter')
    await says(t, 'Off')
    await key('Control+Enter')
    await says(t, 'Browsers protected')
    old = await p.locator('.addr .v6').get_attribute('aria-label')
    await key('n')
    await expect(p.locator('.addr .v6')).not_to_have_attribute('aria-label', old)
    await tab_to('menu:mode')
    await key('Enter')
    await key('ArrowDown')
    await key('Enter')
    await says(t, 'Protected Everything')
    # The first time it is a trial: the keyboard lands on Keep.
    await expect(p.locator('#trial [data-k="keep:"]')).to_be_focused()
    await key('Enter')
    await expect(p.locator('#trial .trial')).to_have_count(0)
    # The list of countries opens with the keyboard in its search field.
    await tab_to('menu:server')
    await key('Enter')
    await expect(t.k('find')).to_be_focused()
    await key('ArrowDown')
    await key('Enter')
    await expect(t.k('menu:server')).to_contain_text('Fastest free server')
    await expect(t.k('menu:server')).to_be_focused()
    await says(t, 'Netherlands')
    await tab_to('st:provider')
    await key('Enter')
    await expect(p.locator('.who')).to_be_visible()
    await key('Escape')
    await expect(p.locator('.who')).to_have_count(0)
    await key('Control+k')
    await p.keyboard.type('chosen programs')
    await key('Enter')
    await expect(t.k('menu:mode')).to_contain_text('Chosen programs')
    await key('/')
    await expect(t.k('q')).to_be_focused()
    await key('Escape')
    await key('2')
    await expect(p.locator('.conn').first).to_be_visible()
    await key('ArrowDown')
    await key('ArrowDown')
    second = await p.evaluate('document.activeElement.dataset.row')
    assert second == await p.locator('.conn').nth(1).get_attribute('data-row')
    await key('x')
    await expect(p.locator(f'.conn[data-row="{second}"]')).to_have_count(0)
    assert await p.evaluate('document.activeElement.classList.contains("conn")'), 'focus was lost after closing'
    await key('b')
    await expect(p.locator('.conn:focus')).to_contain_text('Next time: blocked')
    await key('ArrowRight')
    await key('Enter')
    await expect(p.locator('.detail')).to_be_visible()
    await key('Escape')
    await expect(p.locator('.detail')).to_have_count(0)
    for n, title in zip('345678', ['Addresses', 'Servers', 'Rules', 'Tools', 'What happened', 'Settings']):
        await key(n)
        await expect(p.locator('h1')).to_have_text(title)
    await tab_to('flip:kill_switch')
    await key('Space')
    await expect(p.get_by_role('switch', name='Kill switch')).to_have_attribute('aria-checked', 'false')


async def slow_answers(t):
    p = await t.open('slow')
    await says(t, 'Browsers protected')
    # The knob moves under the finger, so nothing has to say that it is waiting.
    await p.click('.big')
    assert await p.locator('.big').get_attribute('aria-checked') == 'false'
    await p.wait_for_timeout(900)
    await expect(p.locator('.toast')).to_have_count(0)
    await says(t, 'Off')
    # Everything else that takes long says so, for as long as it takes.
    await choose(t, 'mode', 'apps')
    await expect(p.locator('#toast')).to_contain_text('Waiting for knet')
    await expect(t.k('menu:mode')).to_contain_text('Chosen programs')
    await expect(p.locator('.toast')).to_have_count(0)


async def signed_out(t):
    await t.make()
    await t.p.goto(t.mock.base + '?scenario=off')
    await expect(t.p.locator('.notice')).to_contain_text('Open knet from the Start menu')
    await t.p.goto(t.mock.base + '?x=1#c=wrong')
    await expect(t.p.locator('.notice')).to_contain_text('one-time code')
    t.errors = [e for e in t.errors if '403' not in e]


async def not_loaded_again(t):
    """Loaded again (F5, the browser's own menu) the page would have no key."""
    p = await t.open('free')
    if not EDGE:
        return await only_text_has_a_menu(t, p)
    await p.evaluate("""() => {
      window.same = true; window.met = [];
      for (const kind of ['keydown', 'contextmenu']) window.addEventListener(kind, (e) => window.met.push([e.key || kind, e.defaultPrevented]));
    }""")
    for key in ['F5', 'Control+F5', 'Control+r', 'Control+Shift+R']:
        await p.keyboard.press(key)
    met = [m for m in await p.evaluate('window.met.splice(0)') if m[0] not in ('Control', 'Shift')]
    assert met == [['F5', True], ['F5', True], ['r', True], ['R', True]], met
    await p.click('.big', button='right')
    await p.click('.panel', button='right', position={'x': 6, 'y': 6})
    await p.evaluate("getSelection().selectAllChildren(document.querySelector('#say'))")
    await p.click('#say', button='right')
    await p.evaluate('getSelection().removeAllRanges()')
    await t.nav('connections')
    await p.click('[data-k=q]', button='right')
    met = await p.evaluate('window.met.splice(0)')
    assert met == [['contextmenu', True], ['contextmenu', True], ['contextmenu', False], ['contextmenu', False]], f'only over text to copy or paste: {met}'
    assert await p.evaluate('window.same')


async def only_text_has_a_menu(t, p):
    """The window cannot be loaded again, and its right-button menu is there only where text can be copied or pasted."""
    asked, menu = [], p.locator('.drop')
    p.on('request', lambda r: r.url.endswith('/hello') and asked.append(r.url))
    for key in ['F5', 'Control+F5', 'Control+r', 'Control+Shift+R']:
        await p.keyboard.press(key)
    await says(t, 'Netherlands')
    assert asked == [], asked
    for nothing, how in [('.big', {}), ('.panel', {'position': {'x': 6, 'y': 6}})]:
        await p.click(nothing, button='right', **how)
        await expect(menu).to_have_count(0)
    await p.evaluate("getSelection().selectAllChildren(document.querySelector('#say'))")
    await p.click('#say', button='right')
    await expect(menu.locator('[data-line]')).to_have_count(1)
    await expect(menu).to_contain_text('Copy')
    await menu.locator('[data-line]').click()
    await expect(menu).to_have_count(0)
    assert (await p.evaluate('navigator.clipboard.readText()')).startswith('Netherlands'), await p.evaluate('navigator.clipboard.readText()')
    await p.evaluate('getSelection().removeAllRanges()')
    await t.nav('connections')
    await p.click('[data-k=q]', button='right')
    assert [re.sub(r'\s*Ctrl.*', '', x) for x in await menu.locator('[data-line]').all_text_contents()] == ['Cut', 'Copy', 'Paste', 'Select all']
    await menu.locator('[data-line]').nth(2).click()
    await expect(p.locator('[data-k=q]')).to_have_value(re.compile('^Netherlands'))


# ---------- faults that must not come back ----------
async def change(p, path, edit):
    async def handle(route):
        try:
            r = await route.fetch()
            await route.fulfill(response=r, json=edit(await r.json()))
        except Exception:
            pass  # a question still open when the test ends; a real fault fails the test's own checks
    await p.route('**/api/' + path, handle)


async def fresh(t, scenario, routes=()):
    p = await t.make(viewport={'width': t.size[0], 'height': t.size[1]})
    p.on('pageerror', lambda e: t.errors.append(str(e)))
    for path, handler in routes:
        await p.route('**/api/' + path, handler)
    await p.goto(f'{t.mock.base}?scenario={scenario}#c=mock')
    return p


def busy(route):
    return route.fulfill(status=500, json={'error': 'knet is busy.'})


async def no_first_answer(t):
    async def hang(route):
        pass
    for bad, extra in [(busy, 'knet is busy.'), (lambda r: r.abort(), ''), (hang, ''), (lambda r: r.fulfill(json={}), ''),
                       (lambda r: r.fulfill(json=None), ''), (lambda r: r.fulfill(json={'status': 'on', 'seen': None, 'traffic': None}), '')]:
        p = await fresh(t, 'on', [('state', bad)])
        await expect(p.locator('.notice')).to_contain_text('knet is not answering. Open it again from the Start menu.')
        await expect(p.locator('.notice')).to_contain_text(extra)
        async with p.expect_request('**/api/state'):
            await p.get_by_role('button', name='Try again').click()
        await p.unroute('**/api/state')
        await expect(p.locator('#say')).to_contain_text('Browsers protected')
        await t.close()


# The code in the address is good for one try that knet answers, and for as many as it does not.
async def no_first_hello(t):
    async def hang(route):
        pass
    for bad in (lambda r: r.abort(), busy, hang):
        asks = []
        p = await fresh(t, 'on', [('hello', bad)])
        p.on('request', lambda r: asks.append(r.url) if '/api/' in r.url else None)
        assert '#' not in p.url, 'the code stays in the address'
        await expect(p.locator('.notice')).to_contain_text('knet is not answering. Open it again from the Start menu.', timeout=25000)
        await expect(p.get_by_role('button', name='Try again')).to_be_visible()
        assert not [a for a in asks if not a.endswith('/hello')], f'asked without a key: {asks}'
        await p.unroute('**/api/hello')
        await expect(p.locator('#say')).to_contain_text('Browsers protected')
        done = len([a for a in asks if a.endswith('/hello')])
        await p.wait_for_timeout(2500)
        assert len([a for a in asks if a.endswith('/hello')]) == done, 'the code is sent again after it was taken'
        await t.close()
    # Loaded again it has no code any more, and needs none.
    p = await fresh(t, 'on')
    await expect(p.locator('#say')).to_contain_text('Browsers protected')
    await p.reload()
    await expect(p.locator('#say')).to_contain_text('Browsers protected')
    await t.close()


async def no_made_up_address(t):
    for scenario, edit in [('bare', None), ('blocked', 'null')]:
        p = await fresh(t, scenario)
        await expect(p.locator('#say')).to_be_visible()
        if edit:
            await change(p, 'state', lambda j: {**j, 'address': {**j['address'], 'current': None}})
            await expect(p.locator('.home .addr')).to_contain_text('No address right now')
            await expect(p.locator('.home .addr')).not_to_contain_text('shown greyed')
        await t.nav('addresses')
        await expect(p.locator('.card.addr')).to_contain_text({'bare': 'Not checked yet', 'blocked': 'No address right now'}[scenario])
        await expect(p.locator('.card.addr')).not_to_contain_text('last address knet made')
        assert '0:0:0:0' not in await p.locator('#main').inner_text()
        await t.close()


async def direct_is_said(t):
    for scenario in ['browsers', 'apps']:
        p = await t.open(scenario)
        await says(t, 'except your home network and 2 things you send direct.')
        await expect(p.locator('.legend')).to_contain_text('what you set to direct')
        await t.close()
    # Video calls inside web pages do not follow the Windows setting: said on one whole line, and where it is chosen.
    for scenario in ['free', 'free-volunteer', 'on', 'free-lost']:
        p = await t.open(scenario)
        line = p.locator('.legend > span')
        await expect(line).to_have_text('Some games, apps and video calls, and what you set to direct, go straight from home')
        assert await line.evaluate('(e) => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().height < 24'), f'cut or on two lines at {t.size}'
        if scenario == 'free':
            await choose(t, 'mode', None)
            await expect(t.k('mode:browsers')).to_contain_text('Everything that follows the Windows setting. Some games, apps and video calls ignore it.')
            await t.sound('mode menu')
        await t.close()
    p = await t.open('everything')
    await expect(t.k('st:provider').locator('small')).to_have_text('Sees your server, and direct sites')
    await t.sound('provider with direct')
    await t.close()
    p = await t.open('blocked')
    await says(t, 'except your home network and 2 things you send direct.')
    await expect(p.locator('.legend')).not_to_contain_text('Nothing goes around')
    await t.nav('settings')
    await p.locator('[data-k="set:kill_switch"] .more').click()
    await expect(p.locator('[data-k="set:kill_switch"]')).to_contain_text('except your home network')


async def who_follows_state(t):
    for scenario in ['blocked', 'lost-everything', 'lost']:
        p = await t.open(scenario)
        await t.k('st:provider').click()
        who = p.locator('.who')
        await expect(who).not_to_contain_text('Which sites you visit, when and how much')
        await expect(who).not_to_contain_text('Your home address, and what you send them')
        await expect(who).not_to_contain_text('Which sites go through it')
        await t.sound('who ' + scenario)
        await t.close()


async def tooltip_fits(t):
    p = await t.open('on')
    box = await p.locator('.plot svg').bounding_box()
    for f in [0, .3, .5, .7, .9]:
        await p.mouse.move(box['x'] + box['width'] * f, box['y'] + box['height'] / 2)
        tip = await p.locator('.tip').bounding_box()
        assert tip['x'] >= box['x'] - 1 and tip['x'] + tip['width'] <= box['x'] + box['width'] + 1, (f, tip, box)
        assert await p.evaluate("() => { const e = document.querySelector('.tip'); return e.scrollWidth <= e.clientWidth }"), 'text runs out of the tooltip'


async def wide_window(t):
    for w, h in [(1440, 900), (1920, 1080)]:
        t.size = (w, h)
        p = await t.open('on')
        await p.wait_for_timeout(300)
        await t.sound('wide')
        assert await p.evaluate("() => { const e = document.querySelector('.home .v6'); return e.scrollWidth <= e.clientWidth }"), f'the address is cut at {w}'
        low = await p.evaluate("() => [document.querySelector('.traffic').getBoundingClientRect(), document.querySelector('.route').getBoundingClientRect()].map(r => [r.left, r.bottom])")
        assert low[0][0] <= low[1][0] + 1 and low[0][1] > h - 90, f'the lower half of the left column is empty at {w}: {low}'
        # who can see what, in the narrow column: room for the words, the buttons under them
        await t.k('st:provider').click()
        words, acts = await p.locator('.who td').first.bounding_box(), await p.locator('.whoacts').bounding_box()
        table = await p.locator('.who table').bounding_box()
        assert words['width'] > 180 and acts['y'] >= table['y'] + table['height'] and acts['x'] + acts['width'] <= table['x'] + table['width'] + 1, (w, words, table, acts)
        await t.sound('who can see what, wide')
        await t.close()


async def state_word_in_side(t):
    for scenario, word in [('on', 'On'), ('off', 'Off'), ('practice', 'Practice'), ('blocked', 'Blocked'), ('lost', 'Tunnel down'), ('connecting', 'Connecting')]:
        p = await t.open(scenario)
        await t.nav('rules')
        b = p.locator('.power b')
        await expect(b).to_have_text(word)
        box, side = await b.bounding_box(), await p.locator('#side').bounding_box()
        assert box and box['width'] > 10 and box['x'] >= 0 and box['x'] + box['width'] <= side['width'], (scenario, box, side)
        assert await b.evaluate('e => e.scrollWidth <= e.parentElement.clientWidth + 1'), scenario + ': word is cut'
        await t.close()


async def blocked_asks_twice(t):
    p = await t.open('blocked')
    for press in [lambda: p.keyboard.press('Control+Enter'), lambda: p.click('.big')]:
        await p.evaluate("() => fetch('/mock/set?scenario=blocked')")
        await p.reload()
        await says(t, 'Internet blocked')
        await press()
        await expect(p.locator('#toast')).to_contain_text('restore your normal connection')
        await p.wait_for_timeout(700)
        assert t.mock.see()['status'] == 'blocked', 'one press removed the block'
        await press()
        await says(t, 'Off')
    await p.evaluate("() => fetch('/mock/set?scenario=blocked')")
    await says(t, 'Internet blocked')
    await t.k('disconnect:').click()
    await says(t, 'Off')


async def gave_up_still_blocking(t):
    p = await t.open('blocked')
    sent = []
    # blocked until the switch says otherwise: the mock comes back by itself
    await change(p, 'state', lambda j: j if sent else {**j, 'wanted': False, 'status': 'blocked', 'protection': {**j['protection'], 'blocking': True, 'holding': True}})
    await p.reload()  # so that the first state it reads is the changed one
    p.on('request', lambda r: r.method == 'POST' and sent.append(r.url.rsplit('/', 1)[1]))
    await says(t, 'Internet blocked')
    await p.click('.big')
    await expect(p.locator('#toast')).to_contain_text('restore your normal connection')
    await p.wait_for_timeout(700)
    await p.click('.big')
    await says(t, 'Off')
    assert 'disconnect' in sent and 'connect' not in sent, f'sent {sent}'


async def rows_hold_still(t):
    p = await t.open('on')
    n = [0]

    def more(j):
        n[0] += 1
        extra = [{**j['open'][0], 'id': 900 + i, 'host': f'new{i}.example.com', 'via': 'tunnel', 'since': 4000000000 + i} for i in range(n[0])]
        return {**j, 'open': j['open'] + extra}
    await t.nav('connections')
    await expect(p.locator('.conn').first).to_be_visible()
    button = p.locator('.conn').nth(3).get_by_role('button', name=re.compile('^Block '))
    name = await button.get_attribute('aria-label')
    await button.hover()
    box = await button.bounding_box()
    await change(p, 'connections', more)
    await p.wait_for_timeout(2600)
    at = await p.evaluate('([x, y]) => document.elementFromPoint(x, y).getAttribute("aria-label")', [box['x'] + box['width'] / 2, box['y'] + box['height'] / 2])
    assert at == name, f'the row moved under the pointer: {name} became {at}'
    await expect(p.locator('.hint')).to_contain_text('new')
    await p.mouse.move(5, t.size[1] - 5)
    await expect(p.locator('.conn').first).to_contain_text('.example.com')
    await expect(p.locator('.hint')).not_to_contain_text(' new')


async def lists_that_fail(t):
    for path, page in [('rules', 'rules'), ('servers', 'servers'), ('free', 'servers'), ('settings', 'settings'), ('connections', 'connections')]:
        for bad, says_ in [(busy, 'knet is busy.'), (lambda r: r.fulfill(json={}), 'cannot read')]:
            p = await fresh(t, 'on', [(path, bad)])
            await expect(p.locator('#say')).to_be_visible()
            await p.keyboard.press(str(['home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings'].index(page) + 1))
            await expect(p.locator('#main .page')).to_contain_text(says_)
            await expect(p.locator('#main .page').get_by_role('button', name='Try again')).to_be_visible()
            await t.sound('failed ' + path)
            async with p.expect_request('**/api/' + path):
                await p.locator('#main .page').get_by_role('button', name='Try again').click()
            await p.unroute('**/api/' + path)
            await expect(p.locator('#main .page')).not_to_contain_text(says_)
            await t.close()


async def one_address_setup(t):
    p = await t.open('bare')
    await t.nav('addresses')
    await expect(t.k('ch:server')).to_have_attribute('aria-checked', 'true')
    await expect(t.k('ch:site')).to_have_attribute('aria-checked', 'false')
    await expect(p.locator('.lead')).to_contain_text('one address until spare ones are added')


async def plain_words(t):
    p = await t.open('on')
    text = ''
    for page in ['home', 'rules', 'tools', 'settings']:
        await t.nav(page)
        await p.wait_for_timeout(200)
        text += await p.locator('#main').inner_text()
    for jargon in ['Windows proxy', 'Block QUIC', "of your home's", 'DNS lookup', 'Port check', 'only speak IPv4']:
        assert jargon not in text, jargon


async def empty_and_odd_results(t):
    p = await t.open('on')
    await t.nav('tools')
    results = {}
    await change(p, 'jobs/*', lambda j: j if j['state'] != 'done' else {**j, 'result': results['now']})
    for tool, result, want in [('devices', {'devices': []}, 'Nothing answered.'), ('dns', {'records': []}, 'Nothing answered.'),
                               ('ports', {'ports': []}, 'Nothing answered.'), ('ping', {'times': []}, 'Nothing answered.'),
                               ('trace', {'stops': []}, 'Nothing answered.'), ('addresses', {'addresses': []}, 'Nothing answered.'),
                               ('speed', {'through': {'down_mbit': 1, 'up_mbit': 1, 'ms': 1}, 'without': None}, 'could not be measured'),
                               ('speed', {'through': {'down_mbit': 1, 'up_mbit': 1, 'ms': 1}, 'without': {'down_mbit': 0, 'up_mbit': 0, 'ms': 1}}, 'could not be measured')]:
        results['now'] = result
        await t.k(f'tool:{tool}').click()
        if await t.k('target').count():
            await t.k('target').fill('example.com')
        await t.k('go').click()
        await expect(p.locator('.out .result')).to_contain_text(want)


async def pasted_web_address(t):
    p = await t.open('on')
    await t.nav('rules')
    box = p.locator('section[data-k=site] [data-k=new]')
    await box.fill('https://www.example.com:8443/page?q=1')
    await box.press('Enter')
    await expect(box).to_have_value('')
    assert [r['match'] for r in t.mock.see()['rules']['sites']][-1] == 'www.example.com'


async def error_toast_stays(t):
    p = await t.open('on')
    await p.route('**/api/address/new', busy)
    await t.k('newAddress:').click()
    await p.wait_for_timeout(5600)
    await expect(p.locator('#toast')).to_contain_text('knet is busy.')
    await p.get_by_role('button', name='Dismiss').click()
    await expect(p.locator('#toast')).to_be_empty()
    t.errors = [e for e in t.errors if 'status of 500' not in e]


# No code fonts anywhere, and an address stands still while it changes.
FONTS = """() => [...new Set([...document.querySelectorAll('*')].flatMap((e) => [null, '::before', '::after'].map((x) => getComputedStyle(e, x).fontFamily)))]"""
CODE_FONT = re.compile(r'monospace|consolas|cascadia|courier|menlo|--mono|\.mono\b', re.I)


async def no_code_fonts(t):
    # What the look is written in, and what draws it: nothing asks for a code font.
    sources = [os.path.join(ROOT, 'ui', 'app.css')] + [os.path.join(ROOT, 'src', n) for n in os.listdir(os.path.join(ROOT, 'src')) if n.startswith('v_') or n in ('gfx.kry', 'look.kry', 'draw.kry', 'pane.kry')]
    assert len(sources) > 8, sources
    for name in sources:
        text = open(name, encoding='utf-8').read()
        assert not CODE_FONT.search(text) and not re.search(r'el\("(code|pre|samp|tt)\b', text), name
    seen = []

    async def look(where):
        seen.extend(f'{where}: {f}' for f in await t.p.evaluate(FONTS) if CODE_FONT.search(f))

    # Fonts do not depend on the size of the window, so each size takes half of it.
    for scenario in ['first', 'on'] if t.size == SIZES[0] else ['off', 'hostile']:
        p = await t.open(scenario)
        for page in PAGES:
            await t.nav(page)
            await p.wait_for_timeout(1300 if page == 'connections' else 250)
            await look(f'{scenario} {page}')
        if scenario == 'on':
            await t.nav('tools')
            await t.k('tool:addresses').click()
            await t.k('go').click()
            await expect(p.locator('.out .v6').first).to_be_visible()
            await look('new addresses')
            await t.nav('servers')
            await t.k('addServer:way').click()
            await look('add a server')
            await p.keyboard.press('Control+k')
            await look('everything box')
        await t.close()
    assert not seen, seen[:6]


async def address_stands_still(t):
    for width in [900, 1100, 1180, 1440, 1600]:
        t.size = (width, 760)
        p = await t.open('on')
        await p.evaluate('() => document.fonts.ready')
        spots = []
        for word in ['1111', 'dddd', 'ffff', '0000']:
            full = ':'.join([word] * 8)
            await change(p, 'state', lambda j: {**j, 'address': {**j['address'], 'current': full}})
            await expect(p.locator('.home .v6')).to_have_attribute('aria-label', full)
            await p.wait_for_timeout(400)
            spots.append(await p.evaluate("""() => { const v = document.querySelector('.home .v6');
                return [v.scrollWidth <= v.clientWidth, ...[...v.querySelectorAll('i')].map((i) => i.offsetLeft)] }"""))
            await p.unroute('**/api/state*')
        assert all(x[0] for x in spots), f'the address is cut at {width}'
        assert all(x == spots[0] for x in spots), f'the characters move at {width}'
        await t.close()


FAULTS = [no_first_answer, no_first_hello, no_made_up_address, direct_is_said, who_follows_state, tooltip_fits, state_word_in_side,
          blocked_asks_twice, gave_up_still_blocking, rows_hold_still, lists_that_fail, one_address_setup, plain_words, empty_and_odd_results, pasted_web_address, error_toast_stays,
          no_code_fonts]


# ---------- long names, empty lists, limits and trials ----------
PAGES = ['home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings']


async def long_names(t):
    p = await t.open('long')
    found = []
    for page in PAGES:
        await t.nav(page)
        await p.wait_for_timeout(1300 if page == 'connections' else 400)
        if page == 'addresses':
            await expect(p.locator('.page table').last).to_contain_text('aaaa')
        found += [f'{page}: {b}' for b in await p.evaluate(BROKEN)]
    await t.nav('home')
    for key in ['menu:server', 'st:laptop', 'st:server']:
        await t.k(key).click()
        found += [f'{key}: {b}' for b in await p.evaluate(BROKEN)]
        await p.keyboard.press('Escape')
    await p.locator('.lrow').first.click()
    found += [f'picked: {b}' for b in await p.evaluate(BROKEN)]
    await t.nav('tools')
    for tool in ['dns', 'devices']:
        await change(p, 'jobs/*', lambda j: j if j['state'] != 'done' else {**j, 'result': {'records': [{'kind': 'Name', 'value': 'x' * 253}]} if 'records' in j['result'] else {'devices': [{'name': 'y' * 253, 'address': 'z' * 60, 'note': 'n' * 100}]}})
        await t.k(f'tool:{tool}').click()
        if await t.k('target').count():
            await t.k('target').fill('a' * 253)
        await t.k('go').click()
        await expect(p.locator('.out .result')).to_be_visible()
        found += [f'{tool}: {b}' for b in await p.evaluate(BROKEN)]
    await t.nav('rules')
    box = p.locator('section[data-k=site] [data-k=new]')
    await box.fill('e' * 63 + '.' + 'f' * 63 + '.' + 'g' * 63 + '.' + 'h' * 61)
    await box.press('Enter')
    await p.locator('section[data-k=site] .item').filter(has_text='eeee').get_by_role('button', name='Block', exact=True).click()
    toast = p.locator('.toast')
    await expect(toast).to_contain_text('from now on')
    at = await toast.bounding_box()
    if at['x'] < 0 or at['x'] + at['width'] > t.size[0] or not await toast.evaluate('e => e.scrollWidth <= e.clientWidth + 1'):
        found.append(f'toast: {at}')
    assert not found, f'{t.size}: {found[:8]}'


async def empty_lists(t):
    p = await t.open('bare')
    for page in PAGES:
        await t.nav(page)
        await p.wait_for_timeout(300)
        await t.sound('empty ' + page)


async def nothing_held(t):
    p = await t.open('lost-everything')
    await change(p, 'state', lambda j: {**j, 'protection': {**j['protection'], 'holding': False, 'blocking': False}})
    await expect(p.locator('.hero .words')).to_contain_text('Until then this PC uses its normal connection.')
    await expect(p.locator('.legend')).to_contain_text('Everything goes straight from home')
    text = await p.locator('#app').inner_text()
    assert 'Nothing goes around' not in text and 'cannot connect' not in text, text[:400]


async def keeps_trying(t):
    p = await t.open('trying')
    await expect(p.locator('.big')).to_have_attribute('aria-checked', 'true')
    async with p.expect_request('**/api/disconnect'):
        await p.click('.big')
    await says(t, 'Off')


async def only_generated(t):
    p = await t.open('on')
    await change(p, 'state', lambda j: {**j, 'address': {**j['address'], 'choice': 'server'}})
    await change(p, 'settings', lambda j: {**j, 'only_generated': True})
    await t.nav('settings')
    await p.get_by_role('switch', name='Close connections on a new address').click()
    await t.nav('home')
    await expect(t.k('menu:choice')).to_contain_text('Never')
    await p.wait_for_timeout(1300)
    await expect(p.locator('.addr')).not_to_contain_text('refused')
    await t.nav('addresses')
    await expect(p.locator('.cmp')).not_to_contain_text('refuses')


async def only_generated_said(t):
    p = await t.open('on')
    await t.nav('settings')
    await p.get_by_role('switch', name='Only ever show made-up addresses').click()
    await t.nav('home')
    await expect(p.locator('.addr')).to_contain_text('Older sites (IPv4 only) are refused, as you chose.')


ELSEWHERE = """(body) => fetch('/api/settings', { method: 'PUT', headers: { 'X-Knet-Key': sessionStorage.getItem('knet-key') }, body }).then((r) => r.ok)"""


async def second_window(t):
    p = await t.open('everything')
    await t.nav('settings')
    switch = p.get_by_role('switch', name='Kill switch')
    await expect(switch).to_have_attribute('aria-checked', 'true')
    assert await p.evaluate(ELSEWHERE, json.dumps({'kill_switch': False, 'lan': 'block'}))
    await expect(switch).to_have_attribute('aria-checked', 'false', timeout=30000)
    await expect(p.get_by_label('Home network', exact=True)).to_have_value('block')
    await t.nav('home')
    await expect(p.locator('.hero .words')).not_to_contain_text('home network')


async def speed_no_tunnel(t):
    p = await t.open('on')
    await t.nav('tools')
    await change(p, 'jobs/*', lambda j: j if j['state'] != 'done' else {**j, 'result': {'through': None, 'without': {'down_mbit': 300, 'up_mbit': 50, 'ms': 10}}})
    await t.k('tool:speed').click()
    await t.k('go').click()
    await expect(p.locator('.out .result')).to_contain_text('Through the tunnel nothing could be measured. Check the server.')
    await expect(p.locator('.out .result')).not_to_contain_text('Turn knet on')
    await expect(p.locator('.out .result table')).to_contain_text('Not measured')


async def shared_addresses(t):
    for scenario, words in [('practice', 'Sites share the spare addresses on this PC, so two sites can get the same one.'),
                            ('everything', 'Sites behind the same network address may share one.')]:
        p = await t.open(scenario)
        await choose(t, 'choice', None)
        await expect(t.k('choice:site')).to_contain_text(words)
        await t.sound('shared ' + scenario)
        await p.keyboard.press('Escape')
        await t.nav('addresses')
        await expect(p.locator('.page')).to_contain_text(words)
        await t.close()


async def name_server_words(t):
    p = await t.open('on')
    await t.nav('settings')
    await p.locator('[data-k="set:dns"] .more').click()
    await expect(p.locator('[data-k="set:dns"]')).to_contain_text('Your choice counts when everything goes through a server you rent or the practice server; a public service then sees the names.')


async def cookies(t):
    p = await t.open('on')
    words = 'Cookies and sign-ins still tell sites who you are.'
    await choose(t, 'choice', None)
    await expect(t.k('choice:site')).to_contain_text(words)
    await p.keyboard.press('Escape')
    await t.nav('addresses')
    await expect(p.locator('.page [data-k=limits]')).to_contain_text(words)
    await t.nav('home')
    await t.k('st:site').click()
    await expect(p.locator('.who')).to_contain_text('Cookies and sign-ins still give you away.')


async def kill_switch_limit(t):
    p = await t.open('on')
    await t.nav('settings')
    await p.locator('[data-k="set:kill_switch"] .more').click()
    await expect(p.locator('[data-k="set:kill_switch"]')).to_contain_text('It protects against a lost tunnel, not against a program on this PC that attacks knet.')


async def leftover(t):
    p = await t.open('leftover')
    await expect(t.k('connect:')).to_have_text('Turn on again')
    await expect(t.k('restore:')).to_have_text('Restore my connection')
    async with p.expect_request('**/api/restore') as asked:
        await t.k('restore:').click()
    assert (await asked.value).post_data == '{}'
    await says(t, 'Off')
    await p.evaluate("() => fetch('/mock/set?scenario=leftover')")
    await says(t, 'Internet blocked')
    async with p.expect_request('**/api/connect'):
        await p.click('.big')
    await says(t, 'Protected Everything')


async def part_notes(t):
    p = await t.open('part-missing')
    await change(p, 'state', lambda j: {**j, 'service': 'none'})
    await p.wait_for_timeout(1200)
    await choose(t, 'mode', None)
    await expect(t.k('mode:browsers')).not_to_contain_text('Program Files')
    await expect(t.k('mode:everything')).to_contain_text('Windows asks once; knet then puts its protected part in Program Files.')
    await t.sound('part missing')
    await t.close()
    p = await t.open('part-other')
    await change(p, 'state', lambda j: {**j, 'service': 'old'})
    await p.wait_for_timeout(1200)
    await choose(t, 'mode', None)
    await expect(t.k('mode:everything')).to_contain_text('from another version. Windows asks before it is replaced. If you did not update knet, choose No.')
    await t.sound('part other')
    await p.keyboard.press('Escape')
    await t.nav('settings')
    await expect(p.locator('[data-k="set:laptop_addresses"]')).to_contain_text('If you did not update knet, choose No.')


async def everything_this_laptop(t):
    p = await t.open('practice')
    await choose(t, 'mode', None)
    await expect(t.k('mode:everything')).to_contain_text('Every program goes through knet: live list, rules, tracker blocking and made-up IPv6 addresses. It does not hide your home address.')
    await t.sound('this PC, everything, preview')
    await t.k('mode:everything').click()
    await says(t, 'Every program goes through knet')
    await p.click('[data-k=keep\\:]')
    await expect(p.locator('.addr')).to_contain_text('Sites still see your home connection. Newer sites (IPv6) see a made-up address of it.')
    await t.sound('this PC, everything, on')
    await change(p, 'state', lambda j: {**j, 'address': {**j['address'], 'can_generate': False}})
    await expect(p.locator('.addr')).not_to_contain_text('made-up address of it')
    await expect(p.locator('.addr')).to_contain_text('Sites still see your home connection.')


# The trial minute.
QUESTION = 'Everything goes through knet now. Does your internet work?'


async def trial_keep(t):
    p = await t.open('off')
    await choose(t, 'mode', 'everything')
    await expect(t.k('menu:mode')).to_contain_text('Everything')
    await p.click('.big')
    card = p.locator('#trial .trial')
    await expect(card).to_contain_text(QUESTION)
    await expect(card).to_contain_text('Without Keep it goes back by itself.')
    keep = card.get_by_role('button', name='Keep', exact=True)
    await expect(keep).to_be_focused()
    await expect(card.get_by_role('button', name='Go back now')).to_be_visible()
    await expect(p.locator('#announce')).to_contain_text('Without Keep it goes back by itself.')
    said = await p.locator('#announce').inner_text()
    await t.sound('trial on home')
    await t.k('st:provider').click()
    await t.sound('trial with the boxes open')
    await p.keyboard.press('Escape')
    await keep.focus()
    # The seconds go down one at a time, evenly, and only the number changes.
    await p.evaluate("() => { window.seen = []; const e = document.querySelector('#trial .secs'); new MutationObserver(() => window.seen.push([performance.now(), +e.textContent])).observe(e, { childList: true, characterData: true, subtree: true }); window.box = e.getBoundingClientRect().width }")
    await p.wait_for_timeout(3600)
    seen, same = await p.evaluate("() => [window.seen, document.querySelector('#trial .secs').getBoundingClientRect().width === window.box]")
    numbers = [n for _, n in seen]
    assert len(numbers) >= 3 and all(a - b == 1 for a, b in zip(numbers, numbers[1:])), f'seconds: {numbers}'
    gaps = [b[0] - a[0] for a, b in zip(seen, seen[1:])]
    assert all(500 < g < 1700 for g in gaps), f'uneven: {gaps}'
    assert same, 'the number changed its width'
    assert await p.locator('#announce').inner_text() == said, 'every second is announced'
    # Focus is given once; Escape does nothing to the trial.
    await p.locator('.big').focus()
    await p.wait_for_timeout(1300)
    await expect(p.locator('.big')).to_be_focused()
    await keep.focus()
    await p.keyboard.press('Escape')
    await p.wait_for_timeout(500)
    assert t.mock.see()['trial'] and t.mock.see()['status'] == 'on'
    for page in PAGES[1:]:
        await t.nav(page)
        await p.wait_for_timeout(200)
        await expect(card).to_contain_text(QUESTION)
        box = await card.bounding_box()
        assert box['y'] >= 0 and box['y'] + box['height'] < t.size[1], box
        await t.sound('trial on ' + page)
    async with p.expect_request('**/api/keep'):
        await keep.click()
    await expect(card).to_have_count(0)
    assert t.mock.see()['settings']['try_first'] is False and t.mock.see()['status'] == 'on'
    await t.nav('settings')
    await expect(p.get_by_role('switch', name='Try everything for a minute first')).to_have_attribute('aria-checked', 'false')


async def trial_go_back(t):
    p = await t.open('trial')
    await expect(p.locator('#trial .trial')).to_contain_text(QUESTION)
    async with p.expect_request('**/api/disconnect'):
        await p.get_by_role('button', name='Go back now').click()
    await expect(p.locator('#trial .trial')).to_have_count(0)
    await says(t, 'Off')


async def trial_lost(t):
    p = await t.open('trial')
    await expect(p.locator('#trial .trial')).to_contain_text(QUESTION)
    await p.route('**/api/state', lambda r: r.abort())
    await expect(p.locator('#trial .trial')).to_contain_text(re.compile(r'This page lost knet\.\s*A trial you did not keep goes back by itself\.'), timeout=25000)
    await expect(p.locator('#trial button')).to_have_count(0)
    await t.sound('trial, page lost knet')
    t.errors = [e for e in t.errors if 'ERR_FAILED' not in e]


async def leftover_asking(t):
    p = await t.open('leftover')
    await change(p, 'state', lambda j: {**j, 'protection': {**j['protection'], 'helper': 'asking', 'part': 'missing'}})
    await expect(p.locator('.hero .words')).to_contain_text('Windows is asking for your approval. Windows asks once')
    await t.sound('leftover, asking')


async def trial_runs_out(t):
    p = await t.open('trial-ending')
    await expect(p.locator('#trial .trial')).to_be_visible()
    await expect(p.locator('#announce')).to_contain_text('10 seconds')
    await t.nav('rules')
    await expect(p.locator('#trial .trial')).to_have_count(0, timeout=25000)
    await expect(p.locator('#main')).to_contain_text('The minute was over without Keep, so knet turned itself off.')
    await t.sound('trial over on rules')
    await t.nav('home')
    await says(t, 'The minute was over without Keep')


async def trial_not_up(t):
    p = await t.open('trial')
    await change(p, 'state', lambda j: {**j, 'status': 'blocked', 'protection': {**j['protection'], 'blocking': True}})
    await expect(p.locator('#trial .trial')).to_contain_text('the tunnel is not up')
    await expect(p.locator('#trial')).not_to_contain_text('goes through knet now')
    await t.sound('trial, not up')


# ---------- 0.4.0 ----------
async def n1_pause(t):
    p = await t.open('on')
    await choose(t, 'pause', None)
    await t.sound('pause menu')
    async with p.expect_request('**/api/pause') as asked:
        await t.k('pause:5').click()
    assert json.loads((await asked.value).post_data) == {'minutes': 5}
    await says(t, 'Paused Back on by itself in')
    await says(t, 'Until then sites see your home address.')
    await expect(p.locator('.addr')).to_contain_text('Your home address. It tells them roughly where you are.')
    await expect(p.locator('.big')).to_have_attribute('aria-checked', 'false')
    await expect(t.k('menu:pause')).to_have_count(0)
    # The switch during a pause means: on again now.
    async with p.expect_request('**/api/connect'):
        await p.click('.big')
    await says(t, 'Browsers protected')
    await choose(t, 'pause', None)
    await t.k('pause:60').click()
    await says(t, 'Paused')
    await t.k('disconnect:').click()
    await says(t, 'Off')
    await t.close()
    p = await t.open('trial')
    await expect(p.locator('#trial .trial')).to_be_visible()
    await expect(t.k('menu:pause')).to_have_count(0)


async def n2_approve_once(t):
    p = await t.open('approve')
    ask = p.locator('.ask')
    await expect(ask).to_contain_text('Skip the Windows question from now on')
    await t.k('later:service').click()
    await expect(ask).to_have_count(0)
    await t.nav('settings')
    row = t.k('approval')
    await expect(row).to_contain_text('Windows asks each time')
    await row.locator('.more').click()
    await t.sound('approval')
    async with p.expect_request('**/api/service/install'):
        await t.k('approve:').click()
    await expect(row).to_contain_text('knet turns on without asking')
    await t.k('unapprove:').click()
    async with p.expect_request('**/api/service/remove'):
        await t.k('unapprove:').click()
    await expect(row).to_contain_text('Windows asks each time')
    await t.close()
    # Nothing is offered to who does not need it, or already has it.
    for scenario in ['on', 'everything', 'first', 'blocked']:
        p = await t.open(scenario)
        await p.wait_for_timeout(300)
        await expect(p.locator('.ask')).to_have_count(0)
        await t.close()


async def n3_new_network(t):
    p = await t.open('new-network')
    ask = p.locator('.ask')
    await expect(ask).to_contain_text('Airport Free Wi-Fi is new here')
    # Turn on: here, now, and later on by itself; this network does not become a trusted one.
    await t.k('guard:').click()
    await says(t, 'Browsers protected')
    assert t.mock.see()['settings']['auto_on'] is True
    await expect(ask).to_contain_text('Trust it only if it is yours.')
    await expect(t.k('guard:')).to_have_count(0)
    async with p.expect_request('**/api/network/known') as asked:
        await t.k('known:yes').click()
    assert json.loads((await asked.value).post_data) == {'known': True}
    await expect(ask).to_have_count(0)
    await t.nav('settings')
    await expect(t.k('network')).to_contain_text('You trust the network')
    await t.k('known:no').click()
    await expect(t.k('network')).to_contain_text('not marked this network')


async def n4_time_connected(t):
    p = await t.open('on')
    await expect(p.locator('.since')).to_have_count(0)
    for secs, words in [(60, '1 min'), (3 * 3600 + 120, '3 h 2 min'), (2 * 86400 + 5, '2 days')]:
        await change(p, 'state', lambda j: {**j, 'since': secs})
        await expect(p.locator('.since')).to_have_text('for ' + words)
        await p.unroute('**/api/state*')


# An older knet.exe that does not send the new answers must not break the page.
async def n5_without_new_answers(t):
    p = await fresh(t, 'everything')
    await change(p, 'state', lambda j: {k: v for k, v in j.items() if k not in ('service', 'network', 'pause')})
    await p.wait_for_timeout(1300)
    await says(t, 'Protected Everything')
    await expect(p.locator('.ask')).to_have_count(0)
    await t.nav('settings')
    await expect(t.k('approval')).to_have_count(0)
    await t.sound('older knet')


WG = '[Interface]\n# Key for %s\nPrivateKey = x\nAddress = 10.2.0.2/32\n[Peer]\n# %s\nPublicKey = y\nEndpoint = %s:51820\n'
wgfile = lambda name, mark, host: {'name': name, 'mimeType': 'text/plain', 'buffer': (WG % (name, mark, host)).encode()}


async def n6_add_files(t):
    p = await t.open('first')
    await t.nav('servers')
    await expect(t.k('waysteps')).to_have_count(0)
    await t.k('addServer:way').click()
    await expect(t.k('waysteps')).to_contain_text('Get a free account')
    await t.sound('where to get a file')
    # Nothing is right, one is right, and names come from the file or its name.
    await t.k('files').set_input_files([{'name': 'photo.conf', 'mimeType': 'text/plain', 'buffer': b'hello'}])
    await expect(p.get_by_role('alert')).to_contain_text('photo.conf: That is not a WireGuard or OpenVPN file.')
    await t.sound('a wrong file')
    await t.k('files').set_input_files([{'name': 'film.conf', 'mimeType': 'text/plain', 'buffer': b'x' * 60001}])
    await expect(p.get_by_role('alert')).to_contain_text('film.conf: This is not a WireGuard or OpenVPN file.')
    t.errors = [e for e in t.errors if 'status of 400' not in e]
    await t.k('files').set_input_files([wgfile('wg-home.conf', 'CH-FREE#4', '203.0.113.50'), wgfile('wg-JP-FREE-9.conf', 'x', '203.0.113.51'),
                                        wgfile('a.conf', 'JP-FREE#12', '203.0.113.52'), wgfile('my box.conf', 'x', '203.0.113.53'), wgfile('UK.conf', 'x', '203.0.113.54')])
    await expect(p.locator('#toast')).to_contain_text('5 servers were added.')
    await expect(t.k('waysteps')).to_have_count(0)
    await expect(p.locator('.item[data-k^="s:"] .txt b')).to_have_count(6)
    names = await p.locator('.item[data-k^="s:"] .txt b').all_text_contents()
    assert sorted(names) == sorted(['Switzerland', 'Japan', 'Japan 2', 'my box', 'United Kingdom', 'This PC']), names
    # The free servers stay the ones in use.
    await expect(t.k('land:')).to_have_attribute('aria-pressed', 'true')
    await expect(p.locator('.item', has_text='In use')).to_have_count(0)
    await t.sound('files')
    # Dropped on any page.
    await t.nav('home')
    await p.evaluate("""(text) => { const d = new DataTransfer(); d.items.add(new File([text], 'NL-1.conf'));
      document.querySelector('#main').dispatchEvent(new DragEvent('drop', { dataTransfer: d, bubbles: true, cancelable: true })); }""", WG % ('k', 'x', '203.0.113.55'))
    row = p.locator('.item[data-k^="s:"]').filter(has_text='Netherlands')
    await row.get_by_role('button', name='Use').click()
    await expect(row).to_contain_text('Chosen')
    # And from Home, under "Your own".
    await t.nav('home')
    await expect(t.k('menu:server')).to_contain_text('Netherlands')
    await choose(t, 'server', None)
    await expect(t.k('from:own')).to_contain_text('Switzerland')
    await t.k('from:own').get_by_role('button', name='Switzerland').click()
    await expect(t.k('menu:server')).to_contain_text('Switzerland')
    assert t.mock.see()['sent'][-1][0] == 'PUT settings' and list(t.mock.see()['sent'][-1][1]) == ['server'], t.mock.see()['sent'][-1]


async def n7_files(t):
    p = await t.open('ways')
    await expect(p.locator('.tiles')).to_contain_text('Country')
    await expect(p.locator('.addr')).to_contain_text('An address in the Netherlands that others use too, instead of your home address 198.51.100.7.')
    await t.k('st:server').click()
    await expect(p.locator('.who')).to_contain_text('Your home address and which sites you visit')
    await t.sound('who sees what')
    await p.keyboard.press('Escape')
    # Files need nothing from Windows, so nothing is asked.
    await expect(p.locator('.ask')).to_have_count(0)
    await choose(t, 'server', None)
    await t.sound('country menu')
    await p.keyboard.press('Escape')
    await t.nav('servers')
    await t.sound('list of files')
    await t.k('fastest:').click()
    await expect(p.locator('#toast')).to_contain_text('Japan is the fastest now: it answered in 96 ms.')
    ch = p.locator('.item[data-k^="s:"]').filter(has_text='Switzerland')
    await ch.get_by_role('button', name='Remove').click()
    await ch.get_by_role('button', name='Click again to remove').click()
    await expect(p.locator('#toast')).to_have_text('Switzerland was removed from knet.')
    await t.nav('home')
    await says(t, 'Japan 0.1 seconds away')
    await t.nav('settings')
    await t.k('set:auto_next').get_by_role('switch').click()
    await p.wait_for_timeout(300)
    assert t.mock.see()['settings']['auto_next'] is False


# ---------- 1.0: the free servers ----------
sent = lambda t: t.mock.see()['sent']
ovpn = lambda name, host, login=True: {'name': name, 'mimeType': 'text/plain', 'buffer': (f'client\ndev tun\nremote {host} 1194 udp\n' + ('auth-user-pass\n' if login else '') + '<ca>\nx\n</ca>\n').encode()}


async def f01_first_press(t):
    p = await t.open('first')
    await expect(p.locator('.addr')).to_contain_text('Free, without an account, and there is nothing to set up.')
    await expect(p.locator('.addr')).to_contain_text('It does not make you anonymous: cookies and sign-ins still tell sites who you are.')
    await expect(p.locator('.ask')).to_have_count(0)
    await expect(p.locator('.big')).to_contain_text('Turn on')
    # Whose servers these are comes first, and nothing is used before the yes.
    card = p.get_by_role('dialog', name='These free servers belong to Riseup')
    for refuse in [lambda: card.get_by_role('button', name='Not now').click(), lambda: p.keyboard.press('Escape'), lambda: p.mouse.click(4, 4)]:
        await p.click('.big')
        for words in ['A small non-profit that lives on donations', 'It says one person costs it about 60 dollars a year. If you use them, please give something: riseup.net/donate.',
                      'Riseup can see your home address and which sites you visit. It says it keeps no record of your address.', 'What you type on https sites stays private.',
                      'Riseup did not make knet and does not answer for it. Its servers can be slow, or gone, at any time.']:
            await expect(card).to_contain_text(words)
        await expect(card.get_by_role('link', name='riseup.net/donate')).to_have_attribute('href', 'https://riseup.net/donate')
        box = await card.bounding_box()
        assert box['x'] >= 0 and box['y'] >= 0 and box['x'] + box['width'] <= t.size[0] and box['y'] + box['height'] <= t.size[1], box
        # The keyboard stays in the card, and reaches the link too.
        stops = set()
        for _ in range(6):
            await p.keyboard.press('Tab')
            assert await p.evaluate("document.activeElement.closest('.ask2') !== null")
            stops.add(await p.evaluate("document.activeElement.tagName + ' ' + document.activeElement.textContent"))
        assert stops == {'A riseup.net/donate', 'BUTTON Not now', 'BUTTON Use Riseup'}, stops
        await refuse()
        await expect(card).to_have_count(0)
        assert sent(t) == [], sent(t)
        assert await p.locator('.big').get_attribute('aria-checked') == 'false'
        await expect(p.locator('.addr')).to_contain_text('nothing to set up')
    await p.click('.big')
    await card.get_by_role('button', name='Use Riseup').click()
    await expect(card).to_have_count(0)
    # The knob answers at once, and what follows is said.
    await expect(p.locator('.big')).to_have_attribute('aria-checked', 'true')
    await expect(p.locator('.hero .words')).to_contain_text(re.compile('Looking for the fastest free server|Trying a free server in Amsterdam'))
    await says(t, 'Netherlands Amsterdam, 0.2 seconds away')
    await expect(p.locator('.addr .v6.v4')).to_have_attribute('aria-label', re.compile(r'^192\.0\.2\.'))
    await expect(p.locator('.addr')).to_contain_text('An address in the Netherlands that others use too, instead of your home address (not checked yet).')
    assert sent(t) == [['PUT settings', {'riseup': True}], ['POST connect', {}]], sent(t)
    await expect(t.k('menu:server')).to_contain_text('Fastest free server')
    await p.click('.big')
    # From now on it is no first start any more.
    await says(t, 'Off Sites see your home address. Turn on, and they see another country instead.')
    await expect(p.locator('.addr')).not_to_contain_text('nothing to set up')
    await t.sound('off again')
    # Once is enough.
    await p.click('.big')
    await expect(p.locator('.big')).to_have_attribute('aria-checked', 'true')
    await expect(p.locator('.ask2')).to_have_count(0)
    await says(t, 'Netherlands Amsterdam, 0.2 seconds away')
    # Taken back in Settings, knet lets go of Riseup's server and says what is missing; switched on there, the same card.
    await t.nav('settings')
    switch = p.get_by_role('switch', name="Riseup's servers")
    await expect(switch).to_have_attribute('aria-checked', 'true')
    await switch.click()
    await expect(switch).to_have_attribute('aria-checked', 'false')
    assert sent(t)[-1] == ['PUT settings', {'riseup': False}], sent(t)
    await t.nav('home')
    await expect(p.locator('.hero .words')).to_contain_text('The free servers belong to Riseup, a small non-profit.')
    await t.nav('settings')
    await switch.click()
    await expect(card).to_contain_text('It promises nothing')
    await card.get_by_role('button', name='Not now').click()
    await expect(switch).to_have_attribute('aria-checked', 'false')
    await switch.click()
    await card.get_by_role('button', name='Use Riseup').click()
    await expect(switch).to_have_attribute('aria-checked', 'true')
    assert sent(t)[-1] == ['PUT settings', {'riseup': True}], sent(t)
    # What knet is, and where its source is.
    about = t.k('g:about')
    with open(os.path.join(ROOT, 'kryos.toml'), encoding='utf-8') as f:
        await expect(about).to_contain_text('knet ' + re.search(r'^version = "([0-9.]+)"', f.read(), re.M).group(1))
    await expect(about).to_contain_text('Free software under the GNU General Public License, version 3 or later. It comes without any warranty.')
    await expect(about.get_by_role('link', name='Source and help')).to_have_attribute('href', 'https://github.com/NORTHTEKDevs/knet')
    await t.close()
    # The seconds between being there and having seen the address.
    p = await t.open('free-looking')
    await expect(p.locator('.addr')).to_contain_text('knet is asking a web service what it sees.')
    await expect(t.k('check:')).to_have_count(0)
    await expect(p.locator('.addr .v6')).to_have_text('Not checked yet')


async def f02_choose_a_country(t):
    p = await t.open('free-off')
    await choose(t, 'server', None)
    rows = await p.evaluate("() => [...document.querySelectorAll('.menu .from')].map((s) => [s.dataset.k, ...[...s.querySelectorAll('.land .cut')].map((b) => b.textContent)])")
    assert rows[0] == ['from:riseup', 'Canada', 'France', 'Netherlands', 'United States'] and rows[1][0] == 'from:volunteer' and rows[1][1:] == sorted(rows[1][1:]) and 'Japan' in rows[1], rows
    assert (await p.locator('.menu .land').first.inner_text()).startswith('Fastest')
    await expect(t.m('land:')).to_have_attribute('aria-pressed', 'true')
    await expect(t.m('land:NL')).to_contain_text('0.20 s')
    assert 'null' not in await p.locator('.menu').inner_text() and 'ms' not in await t.m('land:NL').inner_text()
    await expect(t.m('from:riseup')).to_contain_text('It says it keeps no record of your address.')
    await expect(t.m('from:volunteer')).to_contain_text('are strangers. They can see which sites you visit.')
    await t.sound('countries')
    await t.m('land:FR').click()
    await expect(p.locator('.menu')).to_have_count(0)
    await expect(t.k('menu:server')).to_be_focused()
    await says(t, 'Off Sites see your home address. Turn on, and they see France instead.')
    assert sent(t) == [['PUT settings', {'server': 'free', 'country': 'FR'}]], sent(t)
    await p.click('.big')
    await says(t, 'France Paris, 0.2 seconds away')
    # While it is on, another choice goes there at once.
    await choose(t, 'server', None)
    await expect(t.m('land:FR')).to_have_attribute('aria-pressed', 'true')
    await t.m('land:US').click()
    await says(t, 'United States Miami')
    assert sent(t)[-1] == ['POST connect', {'server': 'free', 'country': 'US'}], sent(t)
    await choose(t, 'server', None)
    await t.m('land:').click()
    await says(t, 'Netherlands Amsterdam')
    assert sent(t)[-1] == ['POST connect', {'server': 'free', 'country': ''}], sent(t)
    await choose(t, 'server', None)
    await expect(t.m('land:')).to_contain_text('Netherlands now')
    # The one that is on already is not asked for again.
    n = len(sent(t))
    await t.m('land:').click()
    await p.wait_for_timeout(300)
    assert len(sent(t)) == n, sent(t)


async def f03_find_among_many(t):
    p = await t.open('free-many')
    for where in ['home', 'servers']:
        await t.nav(where)
        rows = p.locator('.menu .land' if where == 'home' else '.page .land')
        if where == 'home':
            await choose(t, 'server', None)
            await expect(t.k('find')).to_be_focused()
        await expect(rows).to_have_count(41)
        await t.sound('forty countries on ' + where)
        shown = lambda: rows.locator('.cut').all_text_contents()
        for typed, want in [('ger', ['Germany']), ('holland', ['Netherlands']), ('uk', ['Ukraine', 'United Kingdom']), ('  NEW z', ['New Zealand']), ('korea', ['South Korea'])]:
            await t.k('find').fill(typed)
            got = [x for x in await shown() if x != 'Your own']
            assert sorted(got) == sorted(want), (typed, got)
        await t.k('find').fill('narnia')
        await expect(t.k('nofind')).to_have_text('No free server in "narnia".')
        await t.sound('no such country on ' + where)
        await t.k('find').fill('')
    # Down is the one below, right the one beside it.
    at = lambda: p.evaluate("(() => { const b = document.activeElement.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top)] })()")
    await t.k('land:AR').focus()
    a = await at()
    await p.keyboard.press('ArrowDown')
    b = await at()
    await p.keyboard.press('ArrowRight')
    c = await at()
    await p.keyboard.press('ArrowLeft')
    assert a[0] == b[0] and b[1] > a[1] and c[0] > b[0] and c[1] == b[1] and await at() == b, (a, b, c)
    # Only the keyboard: C, type, Enter.
    await t.nav('home')
    await p.keyboard.press('c')
    await expect(t.k('find')).to_be_focused()
    await p.keyboard.type('can')
    await p.keyboard.press('Enter')
    await expect(t.k('menu:server')).to_contain_text('Canada')
    await p.keyboard.press('c')
    await p.keyboard.press('ArrowDown')
    await p.keyboard.press('ArrowDown')
    assert await p.evaluate('document.activeElement.dataset.k') == 'land:CA'
    # Typing goes on in the field; Escape closes and gives the keyboard back; Tab out closes too.
    await p.keyboard.type('fr')
    await expect(t.k('find')).to_have_value('fr')
    await p.keyboard.press('Escape')
    await expect(p.locator('.menu')).to_have_count(0)
    await expect(t.k('menu:server')).to_be_focused()
    await p.keyboard.press('c')
    await t.k('menu:mode').focus()
    await expect(p.locator('.menu')).to_have_count(0)


async def f04_volunteers_once(t):
    p = await t.open('free-off')
    card = p.get_by_role('dialog', name='The servers in Japan belong to volunteers')
    for refuse in [lambda: card.get_by_role('button', name='Not now').click(), lambda: p.keyboard.press('Escape'), lambda: p.mouse.click(4, 4)]:
        await choose(t, 'server', None)
        await t.m('land:JP').click()
        for words in ['Strangers run them', 'can see your home address and which sites you visit', 'The project keeps your address for three months or more, and each volunteer\'s computer keeps where you went for two weeks or more.', 'What you type stays private', 'Only some of them work at any moment.']:
            await expect(card).to_contain_text(words)
        box = await card.bounding_box()
        assert box['x'] >= 0 and box['y'] >= 0 and box['x'] + box['width'] <= t.size[0] and box['y'] + box['height'] <= t.size[1], box
        # The keyboard stays in the card.
        for _ in range(3):
            await p.keyboard.press('Tab')
            assert await p.evaluate("document.activeElement.closest('.ask2') !== null")
        await refuse()
        await expect(card).to_have_count(0)
        assert sent(t) == [], sent(t)
        await expect(t.k('menu:server')).to_contain_text('Fastest free server')
    await choose(t, 'server', None)
    await t.m('land:JP').click()
    await card.get_by_role('button', name='Use them').click()
    await expect(t.k('menu:server')).to_contain_text('Japan')
    assert sent(t) == [['PUT settings', {'volunteers': True}], ['PUT settings', {'server': 'free', 'country': 'JP'}]], sent(t)
    # Once is enough.
    await choose(t, 'server', None)
    await t.m('land:KR').click()
    await expect(t.k('menu:server')).to_contain_text('South Korea')
    await expect(p.locator('.ask2')).to_have_count(0)
    # Switched off again in Settings, the country goes too; switched on there, the same card.
    await t.nav('settings')
    switch = p.get_by_role('switch', name='Servers of volunteers')
    await expect(switch).to_have_attribute('aria-checked', 'true')
    await switch.click()
    await expect(switch).to_have_attribute('aria-checked', 'false')
    assert sent(t)[-1] == ['PUT settings', {'volunteers': False}] and t.mock.see()['settings']['country'] == ''
    await switch.click()
    await expect(p.locator('.ask2')).to_contain_text('Strangers run them')
    await p.get_by_role('button', name='Not now').click()
    await expect(switch).to_have_attribute('aria-checked', 'false')
    # What they are can be read at any time.
    await t.nav('servers')
    await t.k('strangers:').click()
    await expect(p.locator('.ask2')).to_contain_text('Strangers run them')
    await p.get_by_role('button', name='Done').click()
    await expect(t.k('strangers:')).to_be_focused()


async def f05_turning_on_with_volunteers(t):
    # The country was chosen on another day and the permission taken back meanwhile.
    p = await t.open('free-volunteer-off')
    await p.evaluate(ELSEWHERE, json.dumps({'volunteers': True, 'country': 'KR'}))
    await expect(t.k('menu:server')).to_contain_text('South Korea')
    await change(p, 'settings', lambda j: {**j, 'volunteers': False})
    await p.reload()
    await says(t, 'Off')
    n = len(sent(t))
    await p.click('.big')
    await expect(p.locator('.ask2')).to_contain_text('The servers in South Korea belong to volunteers')
    await p.get_by_role('button', name='Not now').click()
    await expect(p.locator('.big')).to_have_attribute('aria-checked', 'false')
    assert len(sent(t)) == n, sent(t)


async def f06_another_address(t):
    p = await t.open('free-nl')
    shown = p.locator('.addr .v6')
    old = await shown.get_attribute('aria-label')
    await expect(t.k('newAddress:')).to_have_attribute('title', re.compile('another free server in the same country'))
    await t.k('newAddress:').click()
    await says(t, 'Switching Changing to another free server.')
    await expect(p.locator('.addr')).to_contain_text('Until now sites saw')
    await expect(shown).to_have_attribute('aria-label', old)
    await says(t, 'Netherlands Amsterdam')
    await expect(shown).not_to_have_attribute('aria-label', old)
    await expect(p.locator('.addr')).to_contain_text('An address in the Netherlands')
    assert sent(t) == [['POST address/new', {}]], sent(t)
    # With the fastest one the country can change, and the page says so before.
    await choose(t, 'server', None)
    await t.m('land:').click()
    await says(t, 'Netherlands')
    await expect(t.k('newAddress:')).to_have_attribute('title', re.compile('another free server, sometimes in another country'))
    await t.k('newAddress:').click()
    await says(t, 'Canada Montreal')
    await expect(t.k('menu:server')).to_contain_text('Fastest free server')
    await t.close()
    # Only one server there: nothing is offered, and the key says why.
    p = await t.open('free-alone')
    await expect(p.locator('.addr .v6')).to_be_visible()
    await expect(t.k('newAddress:')).to_have_count(0)
    await p.keyboard.press('n')
    await expect(p.locator('#toast')).to_have_text('There is no other free server in Sweden right now.')
    await t.nav('addresses')
    await expect(t.k('newAddress:')).to_be_disabled()


async def f07_by_itself(t):
    p = await t.open('free')
    await expect(p.locator('.addr')).not_to_contain_text('New one in')
    await choose(t, 'move', None)
    await expect(p.locator('.menu')).to_contain_text('Downloads and calls that are running then stop.')
    await t.sound('when addresses change')
    await t.k('move:10').click()
    await expect(p.locator('.menu')).to_have_count(0)
    await expect(t.k('menu:move')).to_contain_text('Every 10 minutes')
    await expect(p.locator('.addr .lab')).to_contain_text(re.compile(r'New one in (10:00|9:5\d)'))
    assert sent(t) == [['PUT settings', {'move_minutes': 10}]], sent(t)
    await t.nav('addresses')
    await expect(t.k('ch:10')).to_have_attribute('aria-checked', 'true')
    await t.k('ch:60').click()
    await expect(t.k('ch:60')).to_have_attribute('aria-checked', 'true')
    await t.nav('settings')
    box = p.get_by_label('Address changes', exact=True)
    await expect(box).to_have_value('60')
    await box.select_option('0')
    await expect(box).to_have_value('0')
    assert sent(t)[-1] == ['PUT settings', {'move_minutes': 0}], sent(t)
    await t.nav('home')
    await expect(p.locator('.addr')).not_to_contain_text('New one in')


async def f08_the_list(t):
    # On its way.
    p = await t.open('free-loading')
    for where in ['home', 'servers']:
        await t.nav(where)
        if where == 'home':
            await choose(t, 'server', None)
        await expect((t.m if where == 'home' else t.k)('ghost')).to_contain_text('Getting the list of free servers.')
        await expect(p.locator('#main .note.bad')).to_have_count(0)
        await t.sound('loading on ' + where)
        await p.keyboard.press('Escape')
    assert sent(t) == [], 'it asks although knet is getting the list already'
    await t.close()
    # Not to be had: why, and once more.
    p = await t.open('free-failed')
    await choose(t, 'server', None)
    await expect(t.m('nolist')).to_contain_text('The list of free servers could not be fetched. Check that this PC is online and try again.')
    await t.sound('failed on home')
    await p.keyboard.press('Escape')
    await t.nav('servers')
    await expect(t.k('nolist')).to_contain_text('could not be fetched')
    await t.sound('failed on servers')
    async with p.expect_request('**/api/free/load') as asked:
        await t.k('freeLoad:').click()
    assert (await asked.value).post_data == '{}'
    await expect(t.k('nolist')).to_contain_text('could not be fetched')
    await t.close()
    # Old: said, and a new one is one press away.
    p = await t.open('free-old')
    await choose(t, 'server', None)
    await expect(t.m('age')).to_contain_text('Some of these servers may be gone.')
    await t.sound('old on home')
    await p.keyboard.press('Escape')
    await t.nav('servers')
    await expect(t.k('age')).to_contain_text(re.compile(r'This list is from \d+ [A-Z][a-z]+\. Some of these servers may be gone\.'))
    await t.k('freeLoad:').click()
    await expect(t.k('age')).to_contain_text('This list is from today at')
    await expect(t.k('age')).not_to_contain_text('may be gone')
    await t.close()
    # Only the volunteers' half is missing.
    p = await t.open('free-half')
    await t.nav('servers')
    await expect(t.k('age')).to_contain_text("The list of the volunteers' servers could not be fetched. Riseup's servers work without it.")
    await expect(p.locator('#main .land')).to_have_count(5)
    await expect(t.k('find')).to_have_count(0)
    await t.k('freeLoad:').click()
    await expect(t.k('from:volunteer')).to_be_visible()
    await t.close()
    # The chosen country is not in it any more.
    p = await t.open('free-none')
    await choose(t, 'server', None)
    await expect(t.m('lacking')).to_have_text('There is no free server in Sweden right now.')
    await t.sound('a country that is gone')


async def f09_sign_in_of_a_file(t):
    p = await t.open('free-off')
    await t.nav('servers')
    await t.k('files').set_input_files([ovpn('de-free-1.protonvpn.udp.ovpn', '203.0.113.60')])
    form = t.k('login')
    await expect(form).to_contain_text('Germany needs the user name and password of its service')
    await expect(t.k('wuser')).to_be_focused()
    await t.sound('sign-in of a file')
    # Both are needed; what the service says about them is shown.
    await t.k('wuser').press('Enter')
    await expect(t.k('wuser')).to_be_focused()
    await t.k('wuser').fill('somebody')
    await t.k('wuser').press('Enter')
    await expect(t.k('wpass')).to_be_focused()
    await p.route('**/api/servers/way', lambda r: r.fulfill(status=400, json={'error': 'The user name or the password is wrong.', 'needs': 'login'}))
    await t.k('wpass').fill('wrong')
    await t.k('wpass').press('Enter')
    await expect(form.get_by_role('alert')).to_have_text('The user name or the password is wrong.')
    await expect(t.k('wpass')).to_have_value('')
    await expect(t.k('wuser')).to_have_value('somebody')
    await p.unroute('**/api/servers/way')
    await t.sound('wrong password')
    await t.k('wpass').fill('right')
    await form.get_by_role('button', name='Add').click()
    await expect(p.locator('#toast')).to_have_text('Germany was added.')
    await expect(form).to_have_count(0)
    body = sent(t)[-1][1]
    assert (sent(t)[-1][0], body['name'], body['user'], body['pass']) == ('POST servers/way', 'Germany', 'somebody', 'right') and 'auth-user-pass' in body['text'], sent(t)[-1]
    # Two files of one service: asked once. One that needs nothing is added at once.
    await t.k('files').set_input_files([ovpn('jp-free-1.ovpn', '203.0.113.61'), ovpn('ca-free-2.ovpn', '203.0.113.62'), ovpn('fi-free-3.ovpn', '203.0.113.63', login=False)])
    await expect(p.locator('#toast')).to_have_text('Finland was added.')
    await expect(form).to_contain_text('2 files need the user name and password of their service')
    await t.k('wuser').fill('u')
    await t.k('wpass').fill('p')
    await t.k('wpass').press('Enter')
    await expect(p.locator('#toast')).to_have_text('2 servers were added.')
    await expect(p.locator('.item[data-k^="s:"]').filter(has_text='Japan')).to_be_visible()
    # Waved away, nothing stays behind.
    await t.k('files').set_input_files([ovpn('it-free-1.ovpn', '203.0.113.64')])
    await t.k('wpass').fill('secret')
    await t.k('loginCancel:').click()
    await expect(form).to_have_count(0)
    await t.k('files').set_input_files([ovpn('it-free-1.ovpn', '203.0.113.64')])
    await expect(t.k('wpass')).to_have_value('')
    t.errors = [e for e in t.errors if 'status of 400' not in e]


async def f10_another_country_than_chosen(t):
    p = await t.open('free-elsewhere')
    await expect(t.k('menu:server')).to_contain_text('Netherlands')
    again = t.k('land:NL')
    await expect(again).to_have_text('Try the Netherlands again')
    await again.click()
    await says(t, 'Netherlands Amsterdam')
    assert sent(t) == [['POST connect', {'server': 'free', 'country': 'NL'}]], sent(t)
    await expect(again).to_have_count(0)


async def f11_who_can_see_what(t):
    keeps = {'free': 'Riseup says it keeps no record of your address.', 'free-volunteer': 'It is the computer of a stranger. Your home address is kept for three months or more, and where you went for two weeks or more.', 'free-university': 'VPN Gate keeps your home address for three months or more, and where you went for two weeks or more.'}
    for scenario, words in keeps.items():
        p = await t.open(scenario)
        await t.k('who').click()
        who = p.locator('.who')
        await expect(who).to_contain_text('That you use a VPN, when and how much. Not the sites behind it. It also sees what goes direct.')
        await expect(who).to_contain_text('Your home address and which sites you visit, not what is inside https pages. ' + words)
        await expect(who).to_contain_text(re.compile('An address in (the Netherlands|Japan) that others use too. Cookies and sign-ins still give you away.'))
        for other in keeps.values():
            if other != words:
                await expect(who).not_to_contain_text(other)
        await t.sound('who, ' + scenario)
        await t.close()
    for scenario, words in [('free-apps', 'It also sees what goes direct.'), ('free-everything', 'It also sees what goes direct.'), ('free-off', 'Which sites you visit, when and how much.'), ('free-connecting', 'Which sites you visit, when and how much.'),
                            ('free-moving', 'Not known right now.'), ('free-blocked', 'Only what goes direct.'), ('free-lost', 'Which sites you reach directly, when and how much.'), ('free-trying', 'Your home address, and what you send them.')]:
        p = await t.open(scenario)
        await t.k('who').click()
        await expect(p.locator('.who')).to_contain_text(words)
        if scenario not in ('free-apps', 'free-everything'):
            await expect(p.locator('.who')).not_to_contain_text('That you use a VPN')
        await t.sound('who, ' + scenario)
        await t.close()
    # Nothing goes direct: then the provider sees nothing else.
    p = await t.open('free-everything')
    await p.evaluate(ELSEWHERE, json.dumps({'lan': 'block'}))
    await change(p, 'rules', lambda j: {**j, 'programs': [], 'sites': []})
    await p.reload()
    await expect(t.k('st:provider')).to_contain_text('Sees a VPN, not the sites')
    await expect(p.locator('.legend')).to_contain_text('Nothing goes around knet')


WATCH = """() => { window.seen = { where: new Set(), says: [] };
  const at = () => { const y = (q) => { const e = document.querySelector(q)?.getBoundingClientRect(); return e ? Math.round(e.top) + '+' + Math.round(e.height) : 'none' };
    window.seen.where.add(['.now', '.addr', '.tiles', '.route', '.big'].map((q) => q + ' ' + y(q)).join(', '));
    const s = document.querySelector('.hero .words').innerText.replace(/\\s+/g, ' ').trim(); if (window.seen.says.at(-1) !== s) window.seen.says.push(s);
    requestAnimationFrame(at); }; at(); }"""


# It may take several servers: one line changes, and nothing else on the page moves.
async def f12_calm_while_connecting(t):
    p = await t.open('free-slow')
    await p.evaluate(WATCH)
    await p.click('.big')
    await expect(p.locator('.hero .acts')).to_contain_text('Cancel')
    await expect(p.locator('#say')).to_contain_text('France Paris', timeout=40000)
    where, says_ = await p.evaluate('() => [[...window.seen.where], window.seen.says]')
    assert len(where) == 1, 'the page moved: ' + ' | '.join(where)
    want = ['Off Sites see', 'Connecting Looking for the fastest free server.', 'Connecting Trying a free server in Amsterdam.', 'Connecting The free server in Amsterdam did not answer. Trying another one there.',
            'Connecting The free server in Amsterdam did not answer. Trying one in Paris.', 'France Paris']
    # Asked once a second, a busy PC can miss a sentence. None may come that is not one of these, or out of turn.
    at = [next((i for i, w in enumerate(want) if s.startswith(w)), -1) for s in says_]
    assert -1 not in at and at == sorted(set(at)) and at[0] == 0 and at[-1] == len(want) - 1 and len(at) >= 4, says_
    # A change of mind while it is still looking.
    await p.click('.big')
    await says(t, 'Off')
    await p.click('.big')
    await expect(p.locator('.hero .words')).to_contain_text('Trying a free server')
    await t.k('disconnect:').click()
    await says(t, 'Off')
    await p.wait_for_timeout(5000)
    await says(t, 'Off')


async def f13_pages_with_free_servers(t):
    for scenario in ['free', 'free-off', 'free-blocked', 'free-volunteer']:
        p = await t.open(scenario)
        for page in PAGES:
            await t.nav(page)
            await p.wait_for_timeout(250)
            await t.sound(f'{scenario} {page}')
            text = await p.locator('#main').inner_text()
            for wrong in ['undefined', 'NaN', 'null', '::', 'your server', 'Your server']:
                assert wrong not in text, f'{scenario} {page} says {wrong}'
        await t.close()
    p = await t.open('free-off')
    await t.nav('servers')
    link = p.get_by_role('link', name='riseup.net/donate')
    assert [await link.get_attribute(a) for a in ('href', 'target', 'rel')] == ['https://riseup.net/donate', '_blank', 'noopener noreferrer']
    # Chosen here while it is off: said, and one press turns it on.
    await t.k('land:US').click()
    await expect(p.locator('#toast')).to_contain_text('Next time knet turns on, sites see the United States.')
    await p.locator('#toast').get_by_role('button', name='Turn on').click()
    await expect(p.locator('.power b')).to_have_text('On')
    await expect(p.locator('.power small')).to_have_text('United States')
    await t.nav('home')
    await says(t, 'United States Miami')


async def f14_new_settings(t):
    p = await t.open('free-off')
    await t.nav('settings')
    for name, key, value in [('Use another country when one does not answer', 'auto_next', False), ('Check what sites see', 'check_address', False)]:
        await p.get_by_role('switch', name=name).click()
        await expect(p.get_by_role('switch', name=name)).to_have_attribute('aria-checked', 'false')
        assert sent(t)[-1] == ['PUT settings', {key: value}], sent(t)
    for key, words in [('volunteers', 'keep records of both for weeks or months'), ('move_minutes', 'with the fastest one the country can change'), ('auto_next', 'Home says so')]:
        await expect(t.k('set:' + key)).not_to_contain_text(words)
        await t.k('set:' + key).get_by_role('button', name=re.compile('^More about')).click()
        await expect(t.k('set:' + key)).to_contain_text(words)
    await t.sound('new settings')
    # Without looking, the page says that it did not look, and looks when asked.
    await t.nav('home')
    await p.click('.big')
    await says(t, 'Netherlands')
    await p.evaluate("() => fetch('/mock/set?scenario=free-unchecked')")
    await expect(p.locator('.addr')).to_contain_text('Not checked yet')
    await expect(p.locator('.addr')).to_contain_text('Checking asks an outside web service what it sees.')
    await t.k('check:').click()
    await t.nav('home')
    await expect(p.locator('.addr .v6.v4')).to_have_attribute('aria-label', re.compile(r'^192\.0\.2\.'))


async def f15_countries_on_home(t):
    p = await t.open('free-off')
    card = t.k('quick')
    lands = lambda: card.locator('.land .cut').all_text_contents()
    assert await lands() == ['Fastest', 'Canada', 'France', 'Netherlands', 'United States'], await lands()
    await expect(card.locator('[aria-pressed=true]')).to_contain_text('Fastest')
    await card.get_by_role('button', name='France').click()
    await says(t, 'Off Sites see your home address. Turn on, and they see France instead.')
    assert sent(t) == [['PUT settings', {'server': 'free', 'country': 'FR'}]], sent(t)
    await expect(card.locator('[aria-pressed=true]')).to_contain_text('France')
    await expect(t.k('menu:server')).to_contain_text('France')
    # A volunteer's country chosen from the list stands here too: what is chosen is never missing.
    await p.evaluate(ELSEWHERE, json.dumps({'volunteers': True, 'country': 'JP'}))
    await expect(card.locator('[aria-pressed=true]')).to_contain_text('Japan')
    await t.sound('a country of volunteers on Home')
    await card.get_by_role('button', name=re.compile(r'^All \d+ countries$')).click()
    await expect(p.locator('.page h1')).to_have_text('Servers')
    await t.nav('home')
    await card.get_by_role('button', name='Netherlands').click()
    await p.click('.big')
    await says(t, 'Netherlands Amsterdam')
    # On, what goes through is worth more than the countries, which are one press away.
    await expect(card).to_have_count(0)
    await expect(t.k('traffic')).to_be_visible()
    await p.click('.big')
    await expect(card).to_be_visible()
    await t.close()
    # No answer from anywhere: the next country is one press away, and goes there at once.
    p = await t.open('free-trying')
    await t.k('quick').get_by_role('button', name='Canada').click()
    assert sent(t)[-1] == ['POST connect', {'server': 'free', 'country': 'CA'}], sent(t)
    await says(t, 'Canada')
    await t.close()
    # The list on its way or not to be had is said here as in the list itself.
    p = await t.open('free-loading')
    await expect(t.k('quick')).to_contain_text('Getting the list of free servers.')
    await t.close()
    p = await t.open('free-failed')
    await expect(t.k('quick').get_by_role('alert')).to_contain_text('could not be fetched')
    async with p.expect_request('**/api/free/load'):
        await t.k('quick').get_by_role('button', name='Try again').click()
    await t.close()
    # Who uses a server of his own is not shown countries.
    p = await t.open('bare')
    await expect(t.k('soon')).to_contain_text('shows here while it is on')
    await expect(t.k('quick')).to_have_count(0)


# The fastest one is never in the country the user is in already, and the page says which that is.
async def f17_outside_the_own_country(t):
    p = await t.open('free-off')
    says_it = 'The quickest one outside the United States'
    await choose(t, 'server', None)
    await expect(t.m('land:')).to_have_text('Fastest' + says_it)
    await t.sound('the fastest, on Home')
    # The own country is one like any other.
    own = t.m('from:riseup').locator('[data-k="land:US"]')
    await expect(own).to_have_text(re.compile(r'^United States0\.\d\d s$'))
    await p.keyboard.press('Escape')
    await expect(t.k('quick').locator('[data-k="land:"]')).to_have_attribute('title', says_it)
    await t.k('quick').get_by_role('button', name='United States').click()
    await says(t, 'Turn on, and they see the United States instead.')
    await expect(p.locator('.ask2')).to_have_count(0)
    assert sent(t) == [['PUT settings', {'server': 'free', 'country': 'US'}]], sent(t)
    await t.nav('servers')
    await expect(t.k('land:')).to_have_text('Fastest' + says_it)
    await t.sound('the fastest, on the servers page')
    await t.k('land:').click()
    await expect(p.locator('#toast')).to_contain_text('sites see the country that answers quickest, outside the United States.')
    # On, the name of the country stands beside it as before, and the line can be read to its end in the small menu too.
    await p.click('.power')
    await expect(t.k('land:')).to_have_text('Fastest' + says_it + 'Netherlands now')
    await t.nav('home')
    await choose(t, 'server', None)
    await expect(t.m('land:')).to_have_text('Fastest' + says_it + 'Netherlands now')
    assert await t.m('land:').locator('.cut small').evaluate('(e) => e.scrollWidth <= e.clientWidth'), 'the line under Fastest is cut'
    await t.sound('the fastest while on, on Home')
    await t.close()
    # Nobody knows yet where the user is.
    p = await t.open('first')
    await choose(t, 'server', None)
    await expect(t.m('land:')).to_have_text('FastestThe one of Riseup that answers quickest')
    # Some countries have an article in the middle of a sentence.
    names = ['Netherlands', 'United States', 'United Kingdom', 'United Arab Emirates', 'Philippines', 'Bahamas', 'Maldives', 'Seychelles', 'Gambia', 'Dominican Republic', 'Czech Republic', 'Central African Republic', 'Cayman Islands']
    ask = names + ['Germany', 'Japan', 'South Korea', 'Finland']
    got = await p.evaluate("(names) => import('/model.js').then((M) => names.map(M.the))", ask) if EDGE else [await p.do('the', n) for n in ask]
    assert got == ['the ' + n for n in names] + ['Germany', 'Japan', 'South Korea', 'Finland'], got


async def f18_new_network_asks_first(t):
    """'Turn on' on a new network is a first use of the free servers too: the card comes before anything changes."""
    p = await t.open('free-new-network')
    await expect(p.locator('.ask')).to_contain_text('Airport Free Wi-Fi is new here')
    card = p.get_by_role('dialog', name='These free servers belong to Riseup')
    await t.k('guard:').click()
    await expect(card).to_contain_text('It promises nothing')
    await card.get_by_role('button', name='Not now').click()
    await expect(card).to_have_count(0)
    assert sent(t) == [] and t.mock.see()['settings']['auto_on'] is False, sent(t)
    await t.k('guard:').click()
    await card.get_by_role('button', name='Use Riseup').click()
    await says(t, 'Netherlands Amsterdam')
    assert sent(t) == [['PUT settings', {'riseup': True}], ['PUT settings', {'auto_on': True}], ['POST network/known', {'known': False}], ['POST connect', {}]], sent(t)


async def f19_a_double_click_does_not_answer(t):
    """The second half of a double click on the switch lands beside the card: that is no "Not now"."""
    p = await t.open('first')
    card = p.get_by_role('dialog', name='These free servers belong to Riseup')
    box = await p.locator('.big').bounding_box()
    x, y = box['x'] + box['width'] / 2, box['y'] + box['height'] / 2
    await p.mouse.click(x, y)
    await p.mouse.click(x, y, again=True)
    await expect(card).to_contain_text('It promises nothing')
    await p.wait_for_timeout(300)
    await expect(card).to_have_count(1)
    assert sent(t) == [], sent(t)
    # a click of its own beside the card still says no
    await p.mouse.click(4, 4)
    await expect(card).to_have_count(0)
    assert await p.locator('.big').get_attribute('aria-checked') == 'false'


async def f16_all_countries_in_a_large_window(t):
    for w, h in [(1440, 900), (1600, 1000), (1920, 1080)]:
        t.size = (w, h)
        p = await t.open('free-many')
        card = t.k('quick')
        await expect(card.locator('.land')).to_have_count(41)
        await t.sound('all countries')
        box, route = [await x.bounding_box() for x in (card, t.k('route'))]
        assert box['x'] > route['x'] + route['width'] and box['y'] + box['height'] <= h, (box, route)
        await card.get_by_role('searchbox').fill('holl')
        await expect(card.locator('.land')).to_have_count(1)
        await p.keyboard.press('Enter')
        await expect(t.k('menu:server')).to_contain_text('Netherlands')
        await card.get_by_role('searchbox').fill('')
        await expect(card.locator('[aria-pressed=true]')).to_contain_text('Netherlands')
        # The rest of the room says who can see what, without being asked. A station marks its line.
        who = t.k('whoall')
        for name, words in [('Your internet provider', 'Which sites you visit, when and how much.'), ('Riseup', 'Nothing: knet is not using it.'), ('Sites', 'Your home address, and what you send them.')]:
            await expect(who.locator('tr').filter(has=p.get_by_role('rowheader', name=name, exact=True))).to_contain_text(words)
        await expect(t.k('who')).to_have_count(0)
        await t.k('st:server').click()
        await expect(who.locator('tr.hl')).to_contain_text('Riseup')
        await expect(card).to_be_visible()
        await t.sound('who can see what')
        await p.keyboard.press('Escape')
        await expect(who.locator('tr.hl')).to_have_count(0)
        # On, the chart and the connections take their places.
        await p.click('.big')
        await says(t, 'Netherlands')
        await expect(who).to_have_count(0)
        await expect(card).to_have_count(0)
        await t.k('who').click()
        await expect(p.locator('.lower .who')).to_contain_text('That you use a VPN')
        await t.close()
    # The lowest window of this kind, with a question from knet above it all.
    t.size = (1440, 800)
    p = await t.open('free-everything-off')
    await expect(p.locator('.ask')).to_be_visible()
    await expect(t.k('whoall')).to_be_visible()
    await t.sound('lowest large window')


# ---------- how it looks, measured ----------
CONTRAST = """() => {
  const parse = (c) => { const m = c.match(/[\\d.]+/g).map(Number); return [m[0], m[1], m[2], m[3] ?? 1]; };
  const over = (a, b) => [0, 1, 2].map((i) => a[i] * a[3] + b[i] * (1 - a[3])).concat(1);
  const lum = (c) => { const f = c.slice(0, 3).map((v) => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * f[0] + .7152 * f[1] + .0722 * f[2]; };
  const bad = new Set(), walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    const e = n.parentElement;
    if (!n.data.trim() || !e.getClientRects().length || e.closest(':disabled, option, script, style, caption, #announce, .old, [aria-hidden=true]:not(.v6 b)')) continue;
    const chain = []; for (let x = e; x; x = x.parentElement) chain.push(x);
    if (chain.some((x) => getComputedStyle(x).visibility === 'hidden')) continue;
    let ground = [13, 13, 13, 1];
    for (const x of chain.reverse()) ground = over(parse(getComputedStyle(x).backgroundColor), ground);
    const s = getComputedStyle(e), ink = over(parse(e.closest('svg') ? s.fill : s.color), ground);
    const [a, b] = [lum(ink), lum(ground)].sort((x, y) => y - x), ratio = (a + .05) / (b + .05);
    // Large text may be a little quieter.
    const big = parseFloat(s.fontSize) >= 24 || (parseFloat(s.fontSize) >= 18.66 && +s.fontWeight >= 700);
    if (ratio < (big ? 3 : 4.5)) bad.add(`${ratio.toFixed(2)} "${n.data.trim().slice(0, 30)}" ${e.className || e.tagName} in ${e.parentElement.className}`);
  }
  return [...bad];
}"""


async def g1_contrast_home(t):
    found = []
    look = lambda: t.p.evaluate(CONTRAST)
    for scenario in ['first', 'free-off', 'free', 'free-connecting', 'free-elsewhere', 'free-blocked', 'free-looking', 'free-moving', 'on', 'timer', 'break', 'trial', 'leftover', 'approve']:
        await t.open(scenario)
        await t.p.wait_for_timeout(200)
        found += [f'{scenario}: {x}' for x in await look()]
        if scenario in ('free', 'free-off'):
            await choose(t, 'server', None)
            found += [f'{scenario} countries: {x}' for x in await look()]
            if scenario == 'free-off':
                await t.m('land:JP').click()
                found += [f'volunteers: {x}' for x in await look()]
            else:
                await t.p.keyboard.press('Escape')
                await choose(t, 'move', None)
                found += [f'when it changes: {x}' for x in await look()]
                await t.p.keyboard.press('Escape')
                await t.k('who').click()
                found += [f'who: {x}' for x in await look()]
        await t.close()
    assert not found, f'{len(found)}: {found[:8]}'


async def g1_contrast_pages(t):
    found = []
    for scenario in ['free', 'free-off', 'on']:
        await t.open(scenario)
        for page in PAGES[1:]:
            await t.nav(page)
            await t.p.wait_for_timeout(250)
            found += [f'{scenario} {page}: {x}' for x in await t.p.evaluate(CONTRAST)]
        await t.close()
    assert not found, f'{len(found)}: {found[:8]}'


async def g2_small_and_whole(t):
    total = sum(os.path.getsize(os.path.join(folder, n)) for folder, _, names in os.walk(os.path.join(ROOT, 'ui')) for n in names)
    assert total < 400_000, f'the page weighs {total} bytes'
    asked = []
    p = await fresh(t, 'free', [])
    p.on('request', lambda r: asked.append(r.url))
    await p.reload()
    await says(t, 'Netherlands')
    assert all(u.startswith(t.mock.base.rstrip('/')) for u in asked), asked


async def g3_scaled_and_still(t):
    # Windows at 125% and 150%, and what is left of a 1920 x 1080 screen then; at 200% the smallest window.
    for scale, w, h in [(1.25, 1180, 780), (1.25, 1536, 760), (1.5, 900, 600), (1.5, 1280, 640), (2, 900, 600)]:
        p = await t.make(viewport={'width': w, 'height': h}, device_scale_factor=scale, reduced_motion='reduce')
        p.on('pageerror', lambda e: t.errors.append(str(e)))
        t.size = (w, h)
        for scenario in ['first', 'free', 'free-connecting', 'free-elsewhere', 'free-blocked', 'on', 'break']:
            await p.goto(f'{t.mock.base}?scenario={scenario}#c=mock')
            await expect(p.locator('.lower .panel, .lower .soon').first).to_be_attached()
            await p.wait_for_timeout(200)
            await t.sound(f'{scenario} at {scale}')
            assert await p.evaluate("() => document.getAnimations().filter((a) => a.playState === 'running').length") == 0, scenario + ' moves although less motion was asked for'
        # The longest words of all: who can see what with a volunteer's server, and the card before the first of them.
        for scenario in ['free-volunteer', 'free-university']:
            await p.goto(f'{t.mock.base}?scenario={scenario}#c=mock')
            await t.k('who').click()
            await expect(p.locator('.who')).to_contain_text('for three months or more, and where you went for two weeks or more.')
            await t.sound(f'who, {scenario} at {scale}')
        await p.goto(f'{t.mock.base}?scenario=free-off#c=mock')
        await choose(t, 'server', None)
        await t.m('land:JP').click()
        assert await p.locator('.ask2').evaluate('(e) => { const r = e.getBoundingClientRect(); return e.scrollHeight <= e.clientHeight && r.top >= 0 && r.bottom <= innerHeight }'), f'the card about volunteers does not fit at {scale}'
        await t.close()


async def g4_focus_is_seen(t):
    p = await t.open('free-off')
    seen = []
    for page in ['home', 'servers', 'addresses', 'settings']:
        await t.nav(page)
        await p.wait_for_timeout(200)
        for _ in range(45):
            await p.keyboard.press('Tab')
            got = await p.evaluate("() => { const e = document.activeElement; if (e === document.body) return null; const s = getComputedStyle(e.matches('.file input') ? e.parentElement : e); return [e.dataset.k || e.className || e.tagName, s.outlineStyle, parseFloat(s.outlineWidth)] }")
            if got and (got[1] == 'none' or got[2] < 2):
                seen.append((page, got))
    assert not seen, seen[:5]


FREE = [f01_first_press, f02_choose_a_country, f03_find_among_many, f04_volunteers_once, f05_turning_on_with_volunteers, f06_another_address, f07_by_itself, f08_the_list, f09_sign_in_of_a_file, f10_another_country_than_chosen,
        f11_who_can_see_what, f12_calm_while_connecting, f13_pages_with_free_servers, f14_new_settings, f15_countries_on_home, f17_outside_the_own_country, f18_new_network_asks_first, f19_a_double_click_does_not_answer, g1_contrast_home, g1_contrast_pages]


LIMITS = [n6_add_files, n7_files, n1_pause, n2_approve_once, n3_new_network, n4_time_connected, n5_without_new_answers, long_names, empty_lists, nothing_held, keeps_trying, only_generated, only_generated_said, second_window, speed_no_tunnel,
          shared_addresses, name_server_words, cookies, kill_switch_limit, leftover, part_notes, everything_this_laptop,
          trial_keep, trial_go_back, trial_lost, trial_runs_out, trial_not_up, leftover_asking]


@contextlib.asynccontextmanager
async def opened():
    if not EDGE:
        browser = Browser()
        yield browser
        await browser.close()
        return
    async with async_playwright() as pw:
        # Never the graphics card: its driver hung under all these pages once.
        browser = await pw.chromium.launch(channel='msedge', headless=True, args=['--disable-gpu', '--disable-gpu-compositing'])
        yield browser
        await browser.close()


async def main():
    jobs = []
    for size in SIZES:
        jobs += [(f'state {n} {size[0]}', state, size, (n,)) for n in STATES]
        jobs += [(f'state gone {size[0]}', state_gone, size, ()), (f'pages {size[0]}', pages, size, ())]
    once = [f for n, f in globals().items() if n.startswith('t') and n[1:3].isdigit()] + [survives_poll, hostile_names, keyboard_only, slow_answers, signed_out, not_loaded_again]
    jobs += [(f.__name__, f, SIZES[i % 2], ()) for i, f in enumerate(once)]
    jobs += [('keyboard_only small', keyboard_only, SIZES[1], ())]
    jobs += [(f'{f.__name__} {size[0]}', f, size, ()) for size in SIZES for f in FAULTS]
    jobs += [(f'{f.__name__} {size[0]}', f, size, ()) for size in SIZES for f in LIMITS]
    jobs += [(f'{f.__name__} {size[0]}', f, size, ()) for size in SIZES for f in FREE]
    jobs += [(f.__name__, f, SIZES[0], ()) for f in [wide_window, f16_all_countries_in_a_large_window, address_stands_still, g2_small_and_whole, g3_scaled_and_still, g4_focus_is_seen]]
    if sys.argv[1:]:
        jobs = [j for j in jobs if any(a in j[0] for a in sys.argv[1:])]
    if os.environ.get('KNET_PART'):  # 1/2: the first half, for two runs side by side
        n, of = map(int, os.environ['KNET_PART'].split('/'))
        jobs = jobs[n - 1::of]
    mocks, start, first, second = [Mock() for _ in range(WORKERS)], time.time(), [], []
    try:
        async with opened() as browser:
            async def one(mock, fn, size, args):
                t = Page(browser, mock, size)
                try:
                    await asyncio.wait_for(fn(t, *args), 300)
                    assert not t.errors, f'console: {t.errors[:3]}'
                except Exception as e:
                    return str(e)[:700] or traceback.format_exc()[-700:]
                finally:
                    if getattr(t, 'context', None):
                        await t.close()

            async def worker(mock, queue, bad):
                while queue:
                    name, *what = job = queue.pop()
                    why = await one(mock, *what)
                    if why:
                        bad.append(job)
                        print(f"{'again' if bad is first else 'FAIL'} {name}: {why}", flush=True)

            expect.set_options(timeout=ROOM['expect'])
            queue = list(reversed(jobs))
            await asyncio.gather(*(worker(m, queue, first) for m in mocks))
            # The PC may have been busy with something else for a while. What failed gets one more
            # try, with more room; what fails twice has failed, and what needed two is named.
            ROOM.update(expect=30000, act=60000)
            expect.set_options(timeout=ROOM['expect'])
            queue = [] if os.environ.get('KNET_ONCE') else list(first)
            await asyncio.gather(*(worker(m, queue, second) for m in mocks[:2]))
    finally:
        for m in mocks:
            m.proc.kill()
    if os.environ.get('KNET_ONCE'):  # while something is being repaired: no second try
        second = first
    late = [j[0] for j in first if j not in second]
    if late:
        print(f'{len(late)} only at the second try: ' + ', '.join(late))
    print(f'{len(jobs) - len(second)} of {len(jobs)} passed in {time.time() - start:.0f} s')
    sys.exit(1 if second else 0)


asyncio.run(main())
