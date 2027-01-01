# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# What a browser would do by itself and knet's window does on its own: choice lists, the right
# button's menu, hints, the caret, selected words, the clipboard, wheel and scrollbars, dropped
# files, clicks. At every scale and at small and large sizes.
#
#   python test/window/own/own.py [part of a name ...]      build test/window/pane first
#
# The window is the real one without a screen (test/window/pane), against design/mock.mjs.
import asyncio, json, os, random, re, subprocess, sys, time, traceback, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, 'test', 'window', 'page'))
import knetpage
from knetpage import Browser, expect
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
WORKERS = int(os.environ.get('KNET_WORKERS', 3))
# width and height in CSS pixels, scale: the smallest one, half of a PC's display, as it opens, large
SHAPES = [((720, 400), 1), ((760, 790), 1.25), ((900, 600), 1.5), ((1180, 780), 1), ((1180, 780), 1.25), ((1440, 900), 2)]
PAGES = ['home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings']
with open(os.path.join(ROOT, 'test', 'ui', 'test_ui.py'), encoding='utf-8') as f:
    BROKEN = re.search(r'BROKEN = """(.*?)"""', f.read(), re.S).group(1)


class Mock:
    def __init__(self):
        self.proc = subprocess.Popen(['node', os.path.join(ROOT, 'design', 'mock.mjs')], stdout=subprocess.PIPE, text=True)
        self.base = self.proc.stdout.readline().split('#')[0]

    def see(self):
        return json.load(urllib.request.urlopen(self.base + 'mock/see'))


class T:
    def __init__(self, browser, mock, shape):
        self.browser, self.mock, (self.size, self.scale), self.errors = browser, mock, shape, []

    async def open(self, scenario='on', page='home', calm=True):
        self.context = await self.browser.new_context(viewport={'width': self.size[0], 'height': self.size[1]}, device_scale_factor=self.scale, reduced_motion='reduce' if calm else None)
        p = self.p = await self.context.new_page()
        p.on('pageerror', lambda e: self.errors.append(str(e)))
        await p.goto(f'{self.mock.base}?scenario={scenario}#c=mock')
        await expect(p.locator('#say')).to_be_visible()
        if page != 'home':
            await self.nav(page)
        return p

    async def nav(self, page):
        await self.p.click(f'[data-k="nav:{page}"]')
        if page != 'home':
            await expect(self.p.locator('h1')).to_be_visible()

    async def close(self):
        await self.context.close()

    # ---- what the window says of itself
    async def facts(self):
        await self.p.look()
        return self.p.facts

    async def box(self, what):
        b = await (self.p.locator(what) if isinstance(what, str) else what).bounding_box()
        return b['x'], b['y'], b['width'], b['height']

    async def within(self, what):
        x, y, w, h = await self.box(what)
        assert x >= 0 and y >= 0 and x + w <= self.size[0] + .5 and y + h <= self.size[1] + .5, f'{what} sticks out of {self.size}: {x, y, w, h}'
        return x, y, w, h

    async def top(self, what='#main'):
        return await self.p.locator(what).evaluate('(e) => e.scrollTop')

    async def most(self, what='#main'):
        return await self.p.locator(what).evaluate('(e) => e.scrollHeight - e.clientHeight')

    # ---- the mouse, down to its single steps
    def px(self, x, y):
        return self.p.mouse.at(x, y)

    async def down(self, x, y, which=0, marks=0):
        await self.p.do('move', *self.px(x, y))
        await self.p.do('down', *self.px(x, y), which, (1 << which) | marks)

    async def up(self, x, y, which=0):
        await self.p.do('up', *self.px(x, y), which, 0)
        await self.p.on_its_way()

    async def press(self, x, y, times=1, marks=0):
        """So many clicks in a row on one place."""
        await self.p.do('apart')
        for _ in range(times):
            await self.down(x, y, 0, marks)
            await self.up(x, y)

    async def drag(self, a, b, steps=6):
        await self.p.do('apart')
        await self.down(*a)
        for i in range(1, steps + 1):
            await self.p.do('move', *self.px(a[0] + (b[0] - a[0]) * i / steps, a[1] + (b[1] - a[1]) * i / steps))
        await self.up(*b)

    async def wheel(self, x, y, notches):
        await self.p.do('move', *self.px(x, y))
        await self.p.do('wheel', *self.px(x, y), round(notches * 120), 0)

    def asked(self, since=0):
        """What it told knet to do: [method path, body]."""
        return [s for s in self.mock.see()['sent']][since:]


def eq(a, b, what=''):
    assert a == b, f'{what}: {a!r} instead of {b!r}'


# ---------- choice lists ----------
async def list_by_mouse(t):
    p = await t.open(page='settings')
    pick, drop = p.locator('select[data-arg="move_minutes"]'), p.locator('.drop')
    words = [w for _, w in (await pick.one())['options']]
    was = (await pick.one())['value']
    await pick.click()
    await expect(drop).to_be_visible()
    eq(await p.locator('.drop > div').all_text_contents(), words, 'the lines')
    eq(await p.locator('.drop [aria-selected=true]').count(), 1, 'the chosen line')
    x, y, w, h = await t.within('.drop')
    a, b, c, d = await t.box(pick)
    assert w >= c - 1 and (abs(y - (b + d)) < 8 or abs(y + h - b) < 8), f'the list is not at its field: {x, y, w, h} and {a, b, c, d}'
    # the line under the pointer is the marked one
    for i in (2, 1, 3):
        await p.locator(f'.drop [data-line="{i}"]').hover()
        eq(await p.locator('.drop .on').get_attribute('data-line'), str(i), 'under the pointer')
    n = len(t.asked())
    await p.locator('.drop [data-line="2"]').click()
    await expect(drop).to_have_count(0)
    eq((await pick.one())['options'][2][0], (await pick.one())['value'], 'chosen')
    eq(json.loads(t.asked(n)[0][1]) if isinstance(t.asked(n)[0][1], str) else t.asked(n)[0][1], {'move_minutes': int((await pick.one())['value'])}, 'told knet')
    # a click beside it closes it, changes nothing and presses nothing
    n = len(t.asked())
    await pick.click()
    x, y, w, h = await t.box('[data-k="nav:rules"]')
    await t.press(x + w / 2, y + h / 2)
    await expect(drop).to_have_count(0)
    await expect(p.locator('h1')).to_have_text('Settings')
    eq(t.asked(n), [], 'nothing told')
    # pressed, taken along and let go on a line
    x, y, w, h = await t.box(pick)
    await p.do('apart')
    await t.down(x + w / 2, y + h / 2)
    lx, ly, lw, lh = await t.box('.drop [data-line="0"]')
    await p.do('move', *t.px(lx + lw / 2, ly + lh / 2))
    await t.up(lx + lw / 2, ly + lh / 2)
    await expect(drop).to_have_count(0)
    eq((await pick.one())['value'], (await pick.one())['options'][0][0], 'taken along')
    assert was is not None


async def list_by_keys(t):
    p = await t.open(page='settings')
    pick, drop = p.locator('select[data-arg="move_minutes"]'), p.locator('.drop')
    values = [v for v, _ in (await pick.one())['options']]
    async def at(i, what):
        await expect(pick).to_have_value(values[i])
        await expect(drop).to_have_count(0)
    await pick.focus()
    await pick.press('Home'); await at(0, 'Home')
    await pick.press('ArrowDown'); await at(1, 'down')
    await pick.press('ArrowRight'); await at(2, 'right')
    await pick.press('ArrowUp'); await at(1, 'up')
    await pick.press('End'); await at(len(values) - 1, 'End')
    await pick.press('ArrowDown'); await at(len(values) - 1, 'no further')
    for key in ('F4', 'Alt+ArrowDown', 'Space'):
        await pick.press(key)
        await expect(drop).to_be_visible()
        await p.keyboard.press('Home')
        await p.keyboard.press('ArrowDown')
        await p.keyboard.press('Escape')
        await at(len(values) - 1, 'Escape changes nothing')
        await expect(pick).to_be_focused()
    await pick.press('F4')
    await p.keyboard.press('Home')
    await p.keyboard.press('Enter')
    await at(0, 'Enter')
    # a letter
    who = p.locator('select[data-arg="lan"]')
    o = (await who.one())['options']
    await who.press(o[1][1][0].lower())
    await expect(who).to_have_value(o[1][0])


async def list_under_the_pointer(t):
    """A list opened by a key appears under a pointer that rests there: only a hand that moves chooses."""
    p = await t.open(page='settings')
    pick, drop = p.locator('select[data-arg="move_minutes"]'), p.locator('.drop')
    first, second = [v for v, _ in (await pick.one())['options']][:2]
    on = lambda: p.locator('.drop .on').get_attribute('data-line')
    await expect(pick).to_have_value(first)
    await pick.click()
    x, y, w, h = await t.box('.drop [data-line="1"]')
    await p.keyboard.press('Escape')
    await expect(drop).to_have_count(0)
    spot = (x + w / 2, y + h / 2)
    await p.do('move', *t.px(*spot))
    for key in ('F4', 'Space', 'Alt+ArrowDown'):
        await pick.press(key)
        await expect(drop).to_be_visible()
        # Windows says so too when only the window has changed
        await p.do('move', *t.px(*spot))
        eq(await on(), '0', f'{key}: the chosen line is marked')
        await p.keyboard.press('Enter')
        await expect(drop).to_have_count(0)
        await expect(pick).to_have_value(first)
    await pick.press('F4')
    await p.do('move', *t.px(spot[0] + 3, spot[1]))
    eq(await on(), '1', 'moved')
    await p.keyboard.press('Enter')
    await expect(pick).to_have_value(second)


async def every_list_fits(t):
    p = await t.open(page='settings')
    seen = 0
    for page in ('settings', 'rules'):
        await t.nav(page)
        for i in range(await p.locator('select').count()):
            pick = p.locator('select').nth(i)
            if (await pick.one())['attrs'].get('disabled') is not None:
                continue
            await pick.click()
            await t.within('.drop')
            bad = await p.evaluate("() => { const d = document.querySelector('.drop'); return [...d.children].filter((e) => e.scrollWidth > e.clientWidth + 1 || e.getBoundingClientRect().right > innerWidth).map((e) => e.textContent) }")
            eq(bad, [], 'cut lines')
            await p.keyboard.press('Escape')
            seen += 1
    assert seen >= 5, seen


# ---------- the menu of the right button ----------
async def list_of_a_button(t):
    """The lists of the start page: in the window, beside their button and not over it, with room for more
    than one line. One that opened upwards stays there while its content gets less, until it is shut."""
    # the servers arrive while their list is open
    p = await t.open('free-loading')
    key, menu = '[data-k="menu:server"]', '.picker > .menu'
    await p.locator(key).click()
    await expect(p.locator(menu + ' [data-k=ghost]')).to_be_visible()
    side = await side_of(t, p, key, menu)
    urllib.request.urlopen(t.mock.base + 'mock/set?scenario=free-off').read()
    await expect(p.locator(menu + ' .land').nth(4)).to_be_visible()
    eq(await side_of(t, p, key, menu), side, 'its side when the servers have arrived')
    await t.close()
    for scenario in ('free', 'trial', 'on'):
        p = await t.open(scenario)
        await lists_of(t, p)
        if scenario != 'on':
            await t.close()
    # and a click on a line does what it says
    n = len(t.asked())
    await p.locator('[data-k="menu:mode"]').click()
    line = p.locator('.picker > .menu [role=menuitemradio][aria-checked=false]').first
    want = (await line.one())['attrs']['data-arg']
    await line.click()
    await expect(p.locator('.picker > .menu')).to_have_count(0)
    said = [json.loads(b) if isinstance(b, str) else b for _, b in t.asked(n)]
    assert any(s and s.get('mode') == want for s in said), f'{want}: {said}'


async def side_of(t, p, key, menu):
    """Above or below its button, and nothing of it hidden: not by the window's edge, not under the card above the page."""
    x, y, w, h = await t.within(menu)
    a, b, c, d = await t.box(key)
    assert y >= b + d or y + h <= b, f'the list lies over its button: {x, y, w, h} and {a, b, c, d}'
    top = (await t.box('#main'))[1]
    assert y >= top, f'its first {top - y} px are hidden: {y, h}, and the page begins at {top}'
    return 'up' if y < b else 'down'


async def lists_of(t, p):
    ways = {}
    third = 'move' if await p.locator('[data-k="menu:move"]').count() else 'choice'
    for name in ('server', 'mode', third):
        key, menu = f'[data-k="menu:{name}"]', '.picker > .menu'
        await p.locator(key).click()
        ways[name] = await side_of(t, p, key, menu)
        (x, y, w, h), (a, b, c, d), top = await t.box(menu), await t.box(key), (await t.box('#main'))[1]
        room = b - top if y < b else t.size[1] - b - d
        assert room >= max(b - top, t.size[1] - b - d) - 1 or await p.locator(menu).evaluate('(e) => e.scrollHeight - e.clientHeight') == 0, f'{name}: there is more room on the other side: {y, h} and {b, d}'
        # what can be seen of its lines
        inner = menu + ' .scroll' if name == 'server' else menu
        rest = await p.locator(inner).evaluate('(e) => e.scrollHeight - e.clientHeight')
        assert rest <= 1 or (await t.box(inner))[3] >= 125, f'{name}: only {(await t.box(inner))[3]} px of the list can be seen, {rest} px are hidden'
        if name == 'server':
            await p.locator(menu + ' input').fill('swed')
            eq(await side_of(t, p, key, menu), ways[name], 'its side while something is typed')
            await p.locator(menu + ' input').fill('')
        await p.keyboard.press('Escape')
        await expect(p.locator(menu)).to_have_count(0)
    if t.size[1] == 400:
        eq(ways['server'], 'up', 'in a low window')
    if t.size[1] == 900:
        eq(set(ways.values()), {'down'}, 'in a high window')


async def right_button(t):
    p = await t.open(page='connections')
    f, drop = p.locator('[data-k=q]'), p.locator('.drop')
    line = lambda name: p.locator('.drop > div', has_text=name)
    async def menu(position=None):
        await f.click(button='right', position=position)
        await expect(drop).to_be_visible()
        await t.within('.drop')
        return [w for w in await p.locator('.drop > div:not([aria-disabled=true])').all_text_contents()]
    eq(await menu(), [], 'nothing to do in an empty field')
    await line('Paste').click()
    await expect(drop).to_be_visible()
    await p.keyboard.press('Escape')
    await expect(drop).to_have_count(0)
    await p.do('clip', 'alpha beta')
    eq(await menu(), ['Paste'], 'something to paste')
    await line('Paste').click()
    await expect(f).to_have_value('alpha beta')
    await expect(drop).to_have_count(0)
    eq(await menu(), ['Paste', 'Select all'], 'something to select')
    await line('Select all').click()
    eq((await t.facts())['caret'], [0, 10], 'all of it')
    # inside the selection it stays, beside it the caret goes there
    eq(await menu({'x': 20, 'y': 12}), ['Cut', 'Copy', 'Paste', 'Select all'], 'something is selected')
    eq((await t.facts())['caret'], [0, 10], 'it stays')
    await line('Cut').click()
    await expect(f).to_have_value('')
    eq((await t.facts())['clip'], 'alpha beta', 'cut')
    # with the keyboard
    await f.press('ContextMenu')
    await expect(drop).to_be_visible()
    for _ in range(3):
        await p.keyboard.press('ArrowDown')
    await p.keyboard.press('Enter')
    await expect(f).to_have_value('alpha beta')
    # a second click with the right button moves it, one with the left closes it
    await menu()
    x, y, w, h = await t.box(f)
    await t.down(x + 30, y + h / 2, 1)
    await t.up(x + 30, y + h / 2, 1)
    await expect(drop).to_have_count(1)
    await t.press(x + 60, y + h + 200)
    await expect(drop).to_have_count(0)
    # where there is nothing to copy there is no menu
    await p.click('h1', button='right')
    await expect(drop).to_have_count(0)


async def menu_at_the_edges(t):
    """Words near every edge: the menu is all in the window."""
    p = await t.open(page='settings')
    await p.do('mark', (await p.locator('h1').one())['key'])
    w, h = t.size
    for x, y in ((w - 3, h - 3), (w - 3, 3), (3, h - 3), (w // 2, h - 3), (w - 12, h // 2)):
        await t.down(x, y, 1)
        await t.up(x, y, 1)
        if await p.locator('.drop').count():
            await t.within('.drop')
            await p.keyboard.press('Escape')


# ---------- hints ----------
async def hints(t):
    p = await t.open()
    tip = p.locator('.balloon')
    power = p.locator('.big')
    text = (await power.one())['attrs']['title']
    await power.hover()
    await asyncio.sleep(.3)
    await expect(tip).to_have_count(0)
    await expect(tip).to_have_text(text)
    await t.within('.balloon')
    # the pointer goes away, and it goes too
    await p.mouse.move(3, t.size[1] - 3)
    await expect(tip).to_have_count(0)
    # pressed: gone, and it does not come back under the pointer
    await power.hover()
    await expect(tip).to_be_visible()
    x, y, w, h = await t.box(power)
    await t.down(x + w / 2, y + h / 2)
    await expect(tip).to_have_count(0)
    await asyncio.sleep(.8)
    await expect(tip).to_have_count(0)
    await p.do('move', *t.px(3, t.size[1] - 3))
    await t.up(3, t.size[1] - 3)


async def hints_fit(t):
    """The ones nearest to the right and to the lower edge, and the longest."""
    p = await t.open()
    for page in ('home', 'connections', 'servers', 'settings'):
        await t.nav(page)
        all_ = await p.evaluate("""() => [...document.querySelectorAll('[title]')].map((e) => [e.title, e.getBoundingClientRect(), e.closest('#main') && document.querySelector('#main').getBoundingClientRect()]).filter(([t, r]) => t && r.width && r.bottom < innerHeight && r.top > 0).map(([t, r]) => [t, r.left + r.width / 2, r.top + r.height / 2])""")
        some = {tuple(k) for k in ([max(all_, key=f) for f in (lambda a: a[1], lambda a: a[2], lambda a: len(a[0]), lambda a: a[1] + a[2])] if all_ else [])}
        for text, x, y in some:
            await p.mouse.move(1, 1)
            await p.mouse.move(x, y)
            await asyncio.sleep(.75)
            if await p.locator('.balloon').count():
                bx, by, bw, bh = await t.within('.balloon')
                assert not (bx <= x < bx + bw and by <= y < by + bh), f'{text} lies on the pointer'
                says = await p.locator('.balloon').text_content()
                # the rows of connections go on moving under it
                assert says == text or page in ('home', 'connections') and says in [a[0] for a in all_ if abs(a[1] - x) < 40], (page, says, text)


# ---------- fields ----------
async def field_by_mouse(t):
    p = await t.open(page='connections')
    f = p.locator('[data-k=q]')
    text = 'alpha beta gamma.delta 12'
    await f.fill(text)
    x, y, w, h = await t.box(f)
    y += h / 2
    caret = lambda: t.facts()
    # from left to right the caret goes through all of it, never back
    had = []
    for i in range(0, 60):
        await p.do('apart')
        await t.down(x + 2 + i * 4, y)
        await t.up(x + 2 + i * 4, y)
        a, b = (await caret())['caret']
        assert a == b
        had.append(b)
    assert had == sorted(had) and had[0] == 0 and had[-1] == len(text) and len(set(had)) >= len(text) - 1, had
    to = lambda i: x + 2 + 4 * next(k for k, v in enumerate(had) if v >= i)
    # double, triple, and with Shift
    await t.press(to(8), y, 2)
    a, b = (await caret())['caret']
    eq(text[a:b].strip(), 'beta', 'a word')
    await p.keyboard.type('X')
    await expect(f).to_have_value('alpha Xgamma.delta 12')
    await p.keyboard.press('Control+z')
    await expect(f).to_have_value(text)
    await t.press(to(8), y, 3)
    eq((await caret())['caret'], [0, len(text)], 'all of it')
    await t.press(to(6), y)
    await t.press(to(16), y, 1, 4)
    a, b = (await caret())['caret']
    assert a in (5, 6) and 15 <= b <= 17, (a, b)
    # taken along, beyond both ends
    await t.drag((to(11), y), (x + w + 200, y + 60))
    a, b = (await caret())['caret']
    assert abs(a - 11) <= 1 and b == len(text), (a, b)
    await t.drag((to(11), y), (max(0, x - 200), max(0, y - 60)))
    a, b = (await caret())['caret']
    assert abs(a - 11) <= 1 and b == 0, (a, b)
    # the pointer is a bar over the field, an arrow beside it
    await p.do('move', *t.px(x + 30, y))
    eq((await t.facts())['shape'], 2, 'over the field')
    await p.do('move', *t.px(t.size[0] - 2, 2))
    eq((await t.facts())['shape'], 0, 'beside it')


async def field_by_keys(t):
    p = await t.open(page='connections')
    f, k = p.locator('[data-k=q]'), p.keyboard
    await f.fill('one two three')
    async def is_(value, a=None, b=None):
        await expect(f).to_have_value(value)
        if a is not None:
            eq((await t.facts())['caret'], [a, a if b is None else b], value)
    for key, *want in (('Home', 0), ('ArrowRight', 1), ('Control+ArrowRight', 4), ('Control+ArrowRight', 8), ('ArrowLeft', 7), ('End', 13), ('Control+ArrowLeft', 8), ('Shift+ArrowRight', 8, 9), ('Shift+End', 8, 13),
                       ('ArrowLeft', 8), ('Shift+Home', 8, 0), ('ArrowRight', 8), ('Shift+Control+ArrowLeft', 8, 4), ('Control+a', 0, 13), ('End', 13)):
        await k.press(key)
        await is_('one two three', *want)
    await k.press('Control+Backspace'); await is_('one two ', 8)
    await k.press('Backspace'); await is_('one two', 7)
    await k.press('Home'); await k.press('Delete'); await is_('ne two', 0)
    await k.press('Control+Delete'); await is_('two', 0)
    await k.press('Shift+ArrowRight'); await k.press('Control+x'); await is_('wo', 0)
    await k.press('End'); await k.press('Control+v'); await is_('wot', 3)
    await k.press('Control+a'); await k.press('Control+c'); eq((await t.facts())['clip'], 'wot')
    await k.press('ArrowRight'); await k.press('Shift+Insert'); await is_('wotwot', 6)
    await k.press('Control+z'); await is_('wot')
    # what is typed in one go goes back in one step, and forth again; before it the step before
    await k.press('Control+a'); await k.type('hello'); await is_('hello', 5)
    await k.press('ArrowLeft'); await k.type('p'); await is_('hellpo', 5)
    await k.press('Backspace'); await k.press('Backspace'); await is_('helo', 3)
    for v in ('hellpo', 'hello', 'wot', 'wo', 'two'):
        await k.press('Control+z'); await is_(v)
    await k.press('Control+y'); await is_('wo'); await k.press('Control+Shift+Z'); await is_('wot')
    await k.press('Control+y'); await is_('hello'); await k.press('End')
    await k.type('!'); await k.press('Control+y'); await is_('hello!', 6)
    for _ in range(130):
        await k.press('Control+z')
    await is_('')
    for _ in range(130):
        await k.press('Control+y')
    await is_('hello!')
    await k.press('Control+a'); await p.do('clip', 'wot'); await k.press('Control+v')
    # what is pasted has one line
    await p.do('clip', 'a\r\nb\tc\x07d')
    await k.press('Control+a'); await k.press('Control+v'); await is_('a b cd')


async def field_with_other_letters(t):
    """Letters of more than one byte and of more than one sign: never half a letter."""
    p = await t.open(page='connections')
    f = p.locator('[data-k=q]')
    text = 'a\u00e4\u20ac\U0001f600e\u0301\U0001f469\u200d\U0001f467\u05d0\u05d1x'
    rnd = random.Random(5)
    await f.fill(text)
    for _ in range(60):
        await p.keyboard.press(rnd.choice(['ArrowLeft', 'ArrowRight', 'Shift+ArrowLeft', 'Shift+ArrowRight', 'Home', 'End', 'Control+ArrowLeft', 'Control+ArrowRight']))
        a, b = (await t.facts())['caret']
        raw = text.encode()
        raw[:a].decode(), raw[:b].decode()
    for key in ('Backspace', 'Delete'):
        await f.fill(text)
        await p.keyboard.press('End' if key == 'Backspace' else 'Home')
        v = text
        for _ in range(20):
            await p.keyboard.press(key)
            had, v = v, (await f.one())['value']
            assert '\ufffd' not in v and v in (text[:len(v)], text[len(text) - len(v):]), repr(v)
            assert len(v) < len(had) and (len(had) - len(v) in (1, 2, 3)), (had, v)  # the pair of people goes as one
            if not v:
                break
        eq(v, '', key)
    # as Windows sends them: one letter after the other
    for c in text:
        await p.do('letter', ord(c), 0)
    await expect(f).to_have_value(text)


async def field_with_very_much(t):
    """Somebody pastes a whole file by mistake: the window goes on."""
    p = await t.open(page='connections')
    f = p.locator('[data-k=q]')
    much = ('0123456789 abcdef, ' * 3200)[:60000]
    await p.do('clip', much)
    took = {}
    async def step(name, work):
        a = time.monotonic()
        await work
        await p.do('facts')
        took[name] = time.monotonic() - a
    await f.focus()
    await step('paste', p.keyboard.press('Control+v'))
    eq(len((await f.one())['value']), 60000)
    x, y, w, h = await t.box(f)
    await step('click', t.press(x + w / 2, y + h / 2))
    await step('double', t.press(x + w / 2, y + h / 2, 2))
    await step('letter', p.keyboard.type('z'))
    await step('home', p.keyboard.press('Home'))
    await step('drag', t.drag((x + 10, y + h / 2), (x + w + 40, y + h / 2)))
    await step('gone', f.fill(''))
    slow = {k: round(v, 2) for k, v in took.items() if v > 3}
    assert not slow, f'slow with 60,000 letters: {slow}'


async def while_the_page_changes(t):
    """A key, a click or a drag at the moment when the page has just been made anew."""
    p = await t.open('off', 'connections')
    f, n = p.locator('[data-k=q]'), 0

    async def anew(*command):
        """This, right after something else has changed: nothing is drawn or measured in between."""
        nonlocal n
        n += 1
        await asyncio.gather(p.do('give', 'own.test', str(n)), p.do(*command))

    async def caret():
        return (await t.facts())['caret']
    text = 'alpha beta gamma'
    await f.fill(text)
    # a hint is there, and goes with the key
    spot = next(e for e in await p.evaluate("() => [...document.querySelectorAll('[title]')].map((e) => { const r = e.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })") if 0 < e[1] < t.size[1])
    for i, (key, value, at) in enumerate((('ArrowLeft', text, 15), ('Backspace', 'alpha beta gama', 14), ('Delete', 'alpha beta gam', 14), ('ArrowRight', 'alpha beta gam', 14), ('Shift+ArrowLeft', 'alpha beta gam', 13))):
        await p.mouse.move(3, t.size[1] - 3)
        await p.mouse.move(*spot)
        await expect(p.locator('.balloon')).to_be_visible()
        await p.keyboard.press(key)
        eq(((await f.one())['value'], (await caret())[1]), (value, at), f'{key} with a hint')
        await expect(p.locator('.balloon')).to_have_count(0)
    # anything else that has changed
    await f.fill(text)
    for i in range(8):
        await anew('key', 37, 0, 0)
    eq(await caret(), [8, 8])
    for i in range(3):
        await anew('key', 39, 0, 0)
    for i in range(2):
        await anew('key', 8, 0, 0)
    for i in range(3):
        await anew('key', 46, 0, 0)
    eq(((await f.one())['value'], await caret()), ('alpha betma', [9, 9]))
    x, y, w, h = await t.box(f)
    y += h / 2
    for times in (1, 2):
        await p.do('apart')
        await p.do('move', *t.px(x + 40, y))
        await anew('down', *t.px(x + 40, y), 0, 1)
        for i in range(8):
            await anew('move', *t.px(x + 45 + i * 6, y))
        await anew('up', *t.px(x + 90, y), 0, 0)
        a, b = await caret()
        assert 2 < a < b < 14, (a, b)
    await anew('down', *t.px(x + 40, y), 1, 2)
    await anew('up', *t.px(x + 40, y), 1, 0)
    await expect(p.locator('.drop')).to_be_visible()
    await p.keyboard.press('Escape')
    # from a row, whose list stood still while it had the keyboard, into the middle of the words
    urllib.request.urlopen(f'{t.mock.base}mock/set?scenario=on').read()
    await f.fill('example')
    await expect(p.locator('.conn').first).to_be_visible()
    x, y, w, h = await t.box(f)
    y += h / 2
    await t.press(x + 36, y)
    want = await caret()
    assert 1 < want[1] < 7, want
    for i in range(3):
        await p.locator('.conn').first.focus()
        await p.do('apart')
        await p.do('down', *t.px(x + 36, y), 0, 1)
        await p.do('up', *t.px(x + 36, y), 0, 0)
        eq(await caret(), want, 'where it was clicked, coming from a row')
    # from one field, which is left with something new in it, into the middle of another
    await t.nav('servers')
    await p.click('[data-act=addServer][data-arg=code]')
    one, two = p.locator('[data-k=code]'), p.locator('[data-k=name]')
    await two.fill('192.0.2.77 and more')
    await one.click()
    x, y, w, h = await t.box(two)
    await t.press(x + 60, y + h / 2)
    want = await caret()
    assert 3 < want[1] < 15, want
    for i in range(4):
        await one.click()
        await p.keyboard.type('x')
        await p.do('apart')
        await p.do('move', *t.px(x + 60, y + h / 2))
        await anew('down', *t.px(x + 60, y + h / 2), 0, 1)
        await anew('up', *t.px(x + 60, y + h / 2), 0, 0)
        eq(await caret(), want, 'where it was clicked')
    # the same where leaving a field sends what was typed, which makes the page anew
    await t.nav('settings')
    one, two = p.locator('input[data-arg=laptop_addresses]'), p.locator('input[data-arg=proxy_port]')
    await two.click()
    x, y, w, h = await t.box(two)
    await t.press(x + 24, y + h / 2)
    want = await caret()
    assert 0 < want[1] < 4, want
    for i in range(4):
        await one.click()
        await p.keyboard.type(str(i + 2))
        await p.do('apart')
        x, y, w, h = await t.box(two)
        await t.down(x + 24, y + h / 2)
        await t.up(x + 24, y + h / 2)
        eq(await caret(), want, 'where it was clicked')
    await t.nav('home')
    await t.nav('settings')
    # the thumb of a scrollbar, and words of the page
    x, y, w, h = await t.box('#main')
    edge, most = x + w - 4, await t.most()
    await p.do('move', *t.px(edge, y + 14))
    await anew('down', *t.px(edge, y + 14), 0, 1)
    for i in range(10):
        await anew('move', *t.px(edge, y + 14 + h * i / 9))
    await anew('up', *t.px(edge, y + h), 0, 0)
    assert abs(await t.top() - most) <= 1, (await t.top(), most)
    await anew('wheel', *t.px(x + w / 2, y + h / 2), 120000, 0)
    eq(await t.top(), 0)
    x, y, w, h = await t.box('h1')
    await p.do('apart')
    await p.do('move', *t.px(x + 2, y + h / 2))
    await anew('down', *t.px(x + 2, y + h / 2), 0, 1)
    for i in range(8):
        await anew('move', *t.px(x + 10 + i * 10, y + h / 2))
    await anew('up', *t.px(x + 80, y + h / 2), 0, 0)
    eq((await t.facts())['marked'], 'Settings')


async def letters_with_altgr(t):
    """AltGr is Ctrl and Alt at once. On many keyboards it types a letter, and that is all it does."""
    p = await t.open(page='connections')
    f = p.locator('[data-k=q]')
    await f.fill('ab')
    await p.do('clip', 'kept')
    want, n = 'ab', len(t.asked())
    for code, sign in ((82, '\u015b'), (75, '\u0142'), (65, '\u0105'), (67, '\u0107'), (88, '\u017a'), (86, '\u201e'), (90, '\u017c'), (89, '\u2190'), (81, '@'), (69, '\u20ac')):
        await p.do('key', code, 24, 0)
        await p.do('letter', ord(sign), 0)
        await p.do('keyup', code)
        want += sign
        eq((await f.one())['value'], want, f'key {chr(code)}')
    eq((await t.facts())['clip'], 'kept')
    await expect(p.locator('.pal')).to_have_count(0)
    eq(t.asked(n), [], 'nothing told to knet')
    # Ctrl alone still does
    await p.keyboard.press('Control+k')
    await expect(p.locator('.pal')).to_be_visible()


async def number_field(t):
    p = await t.open(page='addresses')
    f = p.locator('[data-k=minutes]')
    if not await f.count():
        await p.click('[data-act="choice"][data-arg="timer"]')
    await f.focus()
    await f.fill('9')
    await f.press('ArrowUp')
    await expect(f).to_have_value('10')
    await f.press('ArrowDown'); await f.press('ArrowDown')
    await expect(f).to_have_value('8')
    await p.keyboard.type('a-e')
    assert re.fullmatch(r'[\d-]*', (await f.one())['value']), (await f.one())['value']
    await f.fill('0')
    await f.press('ArrowDown')
    await expect(f).to_have_value('1')
    await f.fill('1440')
    await f.press('ArrowUp')
    await expect(f).to_have_value('1440')


async def late_answers(t):
    # knet takes a while to answer: what is typed or counted meanwhile stays, and the newest goes last
    p = await t.open(page='addresses')
    f = p.locator('[data-k=minutes]')
    if not await f.count():
        await p.click('[data-act="choice"][data-arg="timer"]')
    await expect(f).to_be_visible()
    said, gate, refuse = [], asyncio.Event(), []

    async def slow(r):
        if r.request.method != 'PUT':
            return await r.fulfill(await r.fetch())
        said.append(json.loads(r.request.post_data)['minutes'])
        await gate.wait()
        if refuse:
            return await r.fulfill(status=400, json={'error': 'Not now.'})
        await r.fulfill(await r.fetch())

    async def anew(i):  # the page is made once more
        await p.do('give', 'test', str(i))
        return (await f.one())['value']

    async def until(n):
        for _ in range(100):
            if len(said) >= n:
                break
            await asyncio.sleep(.05)
        await asyncio.sleep(.4)
        eq(len(said), n, str(said))
    await p.route('**/api/settings', slow)
    await f.fill('20')
    for i in range(5):
        await f.press('ArrowUp')
        eq(await anew(i), str(21 + i), 'counted on while knet was slow')
    await until(1)
    eq(said, [21])
    await f.fill('300')
    gate.set()
    await until(2)
    eq(said, [21, 25], 'the newest one last')
    eq(await anew(9), '300', 'typed while the answer came')
    await f.press('Enter')
    await until(3)
    eq(said[2], 300)
    # left before knet has answered: it shows what was said, not what was there before
    gate.clear()
    await f.fill('40')
    await f.press('Tab')
    await until(4)
    eq(await anew(10), '40', 'left, and knet is slow')
    gate.set()
    await until(4)
    eq(await anew(11), '40')
    # knet does not want it: back to what holds
    refuse.append(1)
    await f.fill('50')
    await f.press('Tab')
    await expect(p.locator('.toast')).to_contain_text('Not now.')
    await until(5)
    eq(await anew(12), '40', 'refused')


# ---------- words on the page ----------
async def words(t):
    p = await t.open(page='settings')
    head, sub = 'h1', '.page .sub, .page header p, .lead'
    x, y, w, h = await t.box(head)
    await t.press(x + 10, y + h / 2, 2)
    eq((await t.facts())['marked'].strip(), 'Settings', 'a word by a double click')
    await p.keyboard.press('Control+c')
    eq((await t.facts())['clip'].strip(), 'Settings', 'copied')
    await t.press(x + 10, y + h / 2, 3)
    eq((await t.facts())['marked'], 'Settings', 'a block by three')
    await t.press(x + w - 4, y + h + 2)
    eq((await t.facts())['marked'], '', 'a click lets it go')
    # over several blocks: a line for each
    a, b, c, d = await t.box('[data-k="set:start_with_windows"] b')
    e, g, i, j = await t.box('[data-k="set:connect_on_start"] b')
    await t.drag((a + 1, b + d / 2), (e + i - 1, g + j / 2))
    said = (await t.facts())['marked'].split('\n')
    assert said[0].startswith('Start when you') and said[-1].startswith('Turn on when it start') and len(said) >= 3, said
    # and backwards the same
    await t.drag((e + i - 1, g + j / 2), (a + 1, b + d / 2))
    eq((await t.facts())['marked'].split('\n')[0][:14], 'Start when you', 'backwards')
    # the right button over selected words copies them
    await p.do('clip', '')
    await t.down(a + 5, b + d / 2, 1)
    await t.up(a + 5, b + d / 2, 1)
    await p.locator('.drop > div', has_text='Copy').click()
    assert (await t.facts())['clip'].startswith('Start when you'), (await t.facts())['clip']
    # words on buttons are pressed, not selected
    await p.do('none')
    a, b, c, d = await t.box('[data-k="nav:rules"]')
    await t.press(a + c / 2, b + d / 2)
    await expect(p.locator('h1')).to_have_text('Rules')
    eq((await t.facts())['marked'], '')


async def everything_with_a_hint(t):
    """Ctrl+A takes all the words, also while a hint shows."""
    p = await t.open(page='settings')
    await p.do('blur')
    await p.keyboard.press('Control+a')
    all_ = (await t.facts())['marked']
    assert len(all_) > 500, all_
    for page in ('connections', 'settings'):
        await t.nav(page)
        await p.do('blur')
        spots = await p.evaluate("() => [...document.querySelectorAll('[title]')].map((e) => { const r = e.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2] })")
        await p.mouse.move(*next(e for e in spots if 0 < e[1] < t.size[1]))
        await expect(p.locator('.balloon')).to_be_visible()
        await p.keyboard.press('Control+a')
        assert len((await t.facts())['marked']) > 100, f'{page}: {(await t.facts())["marked"]!r}'
        await expect(p.locator('.balloon')).to_have_count(0)


# ---------- scrolling ----------
async def wheel_and_bar(t):
    p = await t.open(page='settings')
    x, y, w, h = await t.box('#main')
    mid = (x + w / 2, y + h / 2)
    most = await t.most()
    assert most > 100, most
    await t.wheel(*mid, -1)
    eq(await t.top(), min(100, most), 'one notch')
    await t.wheel(*mid, -.25)
    assert abs(await t.top() - min(125, most)) <= 1, 'a touchpad turns less than a notch'
    await t.wheel(*mid, 40)
    eq(await t.top(), 0, 'the upper end')
    await t.wheel(*mid, -200)
    assert abs(await t.top() - most) <= 1, 'the lower end'
    await t.wheel(*mid, 200)
    # the bar: beside the thumb a page, the thumb is taken along
    edge = x + w - 4
    await t.press(edge, y + h - 8)
    assert abs(await t.top() - min(most, h * 7 / 8)) < 3, await t.top()
    await t.wheel(*mid, 200)
    await t.drag((edge, y + 12), (edge + 30, y + h + 200))
    assert abs(await t.top() - most) <= 1, f'the thumb to the lower end: {await t.top()} of {most}'
    await t.wheel(*mid, 200)
    await t.drag((edge, y + 12), (edge, y + 12 + 40), 9)
    assert 20 < await t.top() < most, 'a part of the way'
    # keys, when nothing has the keyboard
    await p.do('blur')
    for key, test in (('Home', lambda v: v == 0), ('PageDown', lambda v: v > h / 2 or abs(v - most) <= 1), ('End', lambda v: abs(v - most) <= 1), ('PageUp', lambda v: v < most), ('Home', lambda v: v == 0), ('ArrowDown', lambda v: v > 10)):
        await p.keyboard.press(key)
        assert test(await t.top()), (key, await t.top(), most)
    # another page begins at its top
    await t.nav('servers')
    eq(await t.top(), 0, 'another page')


async def wheel_in_a_list(t):
    """A list in the page takes the wheel, and the page behind an open menu stays."""
    p = await t.open('free-on', calm=True)
    await p.click('[data-k="menu:server"]')
    await expect(p.locator('.menu')).to_be_visible()
    inner = await p.evaluate("() => { const m = document.querySelector('.menu'); return [m, ...m.querySelectorAll('*')].filter((e) => getComputedStyle(e).overflowY === 'auto' && e.scrollHeight > e.clientHeight + 4).map((e) => { const r = e.getBoundingClientRect(); return [e.className, r.left + r.width / 2, r.top + r.height / 2] }) }")
    if inner:
        name, x, y = inner[0]
        what = '.' + '.'.join(name.split())
        was = await t.top()
        await t.wheel(x, y, -1)
        assert await t.top(what) > 0, 'the list'
        eq(await t.top(), was, 'the page behind')
    await t.within('.menu')


# ---------- the mouse on things ----------
async def press_and_let_go(t):
    """A click is pressed and let go on the same thing, with the left button."""
    p = await t.open(page='settings')
    a, b, c, d = await t.box('[data-k="nav:rules"]')
    e, f, g, h = await t.box('[data-k="nav:tools"]')
    one, two = (a + c / 2, b + d / 2), (e + g / 2, f + h / 2)
    async def still(): await expect(p.locator('h1')).to_have_text('Settings')
    await t.down(*one); await t.up(*two); await still()
    for which in (1, 2):
        await t.down(*one, which); await t.up(*one, which); await still()
    await t.down(*one); await p.do('leave'); await t.up(*one)
    await t.nav('settings')
    # away and back again is a click
    await t.down(*one)
    await p.do('move', *t.px(*two)); await p.do('move', *t.px(*one))
    await t.up(*one)
    await expect(p.locator('h1')).to_have_text('Rules')


async def clicks_heard_late(t):
    """On a busy computer clicks are dealt with later than they were made: what belongs together is told by when
    they were made."""
    p = await t.open(page='settings')
    x, y, w, h = await t.box('h1')
    async def two(first, wait, second):
        await p.do('apart')
        await p.do('clip', 'nothing')
        for ago in (first, second):
            await p.do('move', *t.px(x + 20, y + h / 2))
            await p.do('down', *t.px(x + 20, y + h / 2), 0, 1, ago)
            await p.do('up', *t.px(x + 20, y + h / 2), 0, 0)
            await asyncio.sleep(wait if ago == first else 0)
        await p.keyboard.press('Control+c')
        return (await t.facts())['clip']
    eq(await two(0, .8, 750), 'Settings', 'made within a double click, the second dealt with later')
    eq(await two(900, 0, 0), 'nothing', 'made one after the other, dealt with at once')


async def switch_twice(t):
    """A double click turns knet on, not on and off again."""
    p = await t.open('off')
    x, y, w, h = await t.box('.big')
    n = len(t.asked())
    await t.press(x + w / 2, y + h / 2, 2)
    await asyncio.sleep(.4)
    got = [a[0] for a in t.asked(n) if a[0].endswith(('/connect', '/disconnect', 'connect'))]
    eq(len(got), 1, f'{got}')


async def every_control(t):
    """At every scale each control is where it is painted: its middle and its four sides."""
    p = await t.open()
    checked = 0

    async def places():
        found = await p.evaluate("""() => { const m = document.querySelector('#main').getBoundingClientRect(); return [...document.querySelectorAll('button, a, input, select')].filter((e) => !e.disabled && e.type !== 'file' && !e.closest('[hidden]')).map((e) => [e, e.getBoundingClientRect()])
            .filter(([e, r]) => r.width > 6 && r.height > 6 && r.top >= 0 && r.bottom <= innerHeight && (!e.closest('#main') || (r.top >= m.top && r.bottom <= m.bottom - 34))).map(([e, r]) => [e.key, e.dataset.k || e.className || e.tagName, r.left, r.top, r.width, r.height]) }""")
        return {key: rest for key, *rest in found}

    async def wrong(key, name, x, y, w, h):
        for ax, ay in ((x + w / 2, y + h / 2), (x + 2, y + h / 2), (x + w - 2, y + h / 2), (x + w / 2, y + 2), (x + w / 2, y + h - 2)):
            hit, bar = await p.do('at', *t.px(ax, ay))
            if bar or not await p.dom.ask(p.id, 'inside', key=hit, top=key):
                return f'{name} at {ax:.1f},{ay:.1f} of {x:.1f},{y:.1f} {w:.1f}x{h:.1f}: something else is there'
    for page in PAGES:
        await t.nav(page)
        there = await places()
        for key in list(there):
            while key in there:
                bad = await wrong(key, *there[key])
                if not bad:
                    checked += 1
                    break
                # a list that goes on by itself has other rows by now
                now = await places()
                assert now.get(key) != there[key], f'{page}: {bad}'
                there = now
    assert checked > 60, checked


# ---------- files ----------
async def files_dropped(t):
    p = await t.open('free-off', 'servers')
    good = b'[Interface]\nPrivateKey = ' + b'A' * 43 + b'=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = ' + b'B' * 43 + b'=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n'
    n = len(t.asked())
    await p.do('drop', '\n'.join(p.keep_files([('B\u00fcro \u20ac 1.conf', good), ('two words.conf', good)])))
    for _ in range(100):
        sent = [a for a in t.asked(n) if a[0].endswith('servers/way')]
        if len(sent) == 2:
            break
        await asyncio.sleep(.1)
    eq(len(sent), 2, 'both files')
    # what is no such file, is not there, is a folder, is too large or is not text ends in words
    folder = os.path.dirname(p.keep_files([('x', b'')])[0])
    for what in (p.keep_files([('letter.txt', b'hello')]), [folder], [folder + '\\not there.conf'], p.keep_files([('large.ovpn', b'x' * 9_000_000)]), p.keep_files([('bin.conf', bytes(range(256)) * 40)]), p.keep_files([('empty.conf', b'')])):
        await p.do('drop', '\n'.join(what))
        await asyncio.sleep(.25)
        assert await p.locator('#toast, .err, .bad, [role=alert]').count(), f'nothing said about {what}'
        await expect(p.locator('h1')).to_be_visible()


async def files_asked_for_once(t):
    """A double click on Choose files asks once; after the answer it can be asked again."""
    p = await t.open('free-off', 'servers')
    pick = p.locator('[data-k=pickfiles]')
    await p.do('show', (await pick.one())['key'])
    x, y, w, h = await t.box(pick)
    n = (await t.facts())['asks']
    await p.do('files', '?')
    await t.press(x + w / 2, y + h / 2, 2)
    await t.press(x + w / 2, y + h / 2)
    await asyncio.sleep(.5)
    eq((await t.facts())['asks'] - n, 1, 'asked')
    await p.do('files', '')
    await asyncio.sleep(.2)
    await t.press(x + w / 2, y + h / 2)
    await asyncio.sleep(.2)
    eq((await t.facts())['asks'] - n, 2, 'asked again')


# ---------- the window as a whole ----------
async def sizes(t):
    """From the smallest to a large one and at every scale: nothing is cut and nothing sticks out."""
    p = await t.open('free-on')
    rnd = random.Random(t.size[0] * 7 + int(t.scale * 100))
    for i in range(16):
        page = PAGES[i % len(PAGES)]
        w, h, s = (720 if i < 8 else 1100, 380, 1.25) if i % 8 == i // 8 else (rnd.randint(720, 1700), rnd.randint(380, 1000), rnd.choice([1, 1.25, 1.5, 1.75, 2, 2.5]))
        await p.do('size', round(w * s), round(h * s), round(96 * s))
        t.size, p.scale = (w, h), s
        await t.nav(page)
        bad = [b for b in await p.evaluate(BROKEN) if not (h < 600 and (b.startswith('home scrolls') or b.startswith('overlap') or b.startswith('lower runs')))]
        bad += await p.evaluate("() => [...document.querySelectorAll('#side > *')].filter((e) => e.getBoundingClientRect().bottom > innerHeight).map((e) => 'below the edge: ' + (e.dataset.k || e.className))")
        assert not bad, f'{page} at {w}x{h}, scale {s}: {bad}'


async def hidden_and_back(t):
    """What a narrow window hides comes back as it was, however many drawings later."""
    p = await t.open('off', 'settings')
    async def size(w, h): await p.do('size', round(w * t.scale), round(h * t.scale), round(96 * t.scale))
    async def side():
        await p.look(new=True)
        return await p.evaluate("() => [...document.querySelectorAll('#side, #side *')].map((e) => { const r = e.getBoundingClientRect(); return [e.tagName, r.left, r.top, r.width, r.height, e.innerText, (e.lines || []).map(String).join(' ')] })")
    await size(1100, 780)
    first = await side()
    for later in (64, 128, 256, 7, 65):
        start, i = p.facts['laid'], 0
        while True:
            await size(900, 780 + i % 2)
            i += 1
            await p.look()
            if p.facts['laid'] >= start + later - 1:
                break
        eq(p.facts['laid'], start + later - 1, 'one drawing for each size')
        await size(1100, 780)
        eq(await side(), first, f'{later} drawings later')
        eq(p.facts['laid'], start + later, 'seen in that drawing')


async def changes_while_open(t):
    """A list, a menu or a hint is open and the window gets another size, loses the keyboard, is minimized."""
    p = await t.open(page='settings')
    for what in ('size', 'active', 'small', 'data'):
        await p.locator('select[data-arg="move_minutes"]').click()
        await expect(p.locator('.drop')).to_be_visible()
        if what == 'size':
            t.size = (max(720, t.size[0] - 90), max(380, t.size[1] - 60))
            await p.do('size', round(t.size[0] * t.scale), round(t.size[1] * t.scale), round(96 * t.scale))
        elif what == 'active':
            await p.do('active', 0); await p.do('active', 1)
        elif what == 'small':
            await p.do('small', 1); await p.do('small', 0)
        else:
            await asyncio.sleep(1.3)
            eq(await p.locator('.drop').count(), 1, 'new answers of knet do not close it')
        if await p.locator('.drop').count():
            await t.within('.drop')
            await p.keyboard.press('Escape')
        await expect(p.locator('.drop')).to_have_count(0)


async def anything(t):
    """Two thousand things done at random. It lives, nothing went wrong inside, and it still works."""
    p = await t.open(calm=False)
    seed = int(os.environ.get('KNET_SEED', 0)) or t.size[0] * 31 + int(t.scale * 100)
    rnd, w, h = random.Random(seed), *t.size
    codes = [8, 9, 13, 27, 32, 33, 34, 35, 36, 37, 38, 39, 40, 45, 46, 65, 67, 70, 75, 86, 88, 89, 90, 93, 112, 115, 116, 191] + list(range(48, 58))
    signs = [ord(c) for c in 'abcdeXYZ 0129./?-:@'] + [0xe4, 0x20ac, 0x1f600, 0x301, 0x5d0]
    clips = ['', 'x', 'example.com', '1.2.3.4', 'a\nb\nc', '\u202eabc', '\U0001f600' * 30, 'knet1.' + 'A' * 200, '9' * 400]
    done = []
    for i in range(2000):
        x, y = rnd.randint(-5, round(w * t.scale) + 5), rnd.randint(-5, round(h * t.scale) + 5)
        r = rnd.random()
        if r < .22: line = ('move', x, y)
        elif r < .42:
            which = rnd.choice([0, 0, 0, 0, 1, 2])
            line = ('down', x, y, which, rnd.choice([1, 1, 5, 9]))
            done.append(line)
            await p.do(*line)
            if rnd.random() < .3:
                await p.do('move', x + rnd.randint(-80, 80), y + rnd.randint(-40, 40))
            line = ('up', x, y, which, 0)
        elif r < .50: line = ('wheel', x, y, rnd.choice([-120, 120, -40, 360, -1200]), rnd.choice([0, 0, 8]))
        elif r < .72: line = ('key', rnd.choice(codes), rnd.choice([0, 0, 0, 4, 8, 12, 16]), 0)
        elif r < .88: line = ('letter', rnd.choice(signs), 0)
        elif r < .91: line = ('clip', rnd.choice(clips))
        elif r < .93: line = ('active', rnd.randint(0, 1))
        elif r < .94: line = ('small', rnd.randint(0, 1))
        elif r < .95: line = ('leave',)
        elif r < .97:
            w, h = rnd.randint(300, 1700), rnd.randint(200, 1000)
            line = ('size', round(w * t.scale), round(h * t.scale), round(96 * t.scale))
        elif r < .98:
            urllib.request.urlopen(f'{t.mock.base}mock/set?scenario={rnd.choice(["on", "off", "blocked", "free-on", "free-off", "many", "slow", "free-lost"])}').read()
            continue
        elif r < .985: line = ('flush',)
        else: line = ('drop', '\n'.join(p.keep_files([('a.conf', b'[Interface]\n')])))
        done.append(line)
        try:
            await p.do(*line)
            eq(await p.do('check'), '', 'inside')
        except AssertionError as e:
            raise AssertionError(f'{e} seed {seed}, step {i}, last: {done[-10:]}')
        if i % 100 == 99:
            await p.look(new=True)
            assert not p.facts['trouble'], (seed, i, p.facts['trouble'], done[-8:])
    urllib.request.urlopen(f'{t.mock.base}mock/set?scenario=on').read()
    for line in (('small', 0), ('active', 1), ('up', 0, 0, 0, 0), ('size', round(1180 * t.scale), round(780 * t.scale), round(96 * t.scale))):
        await p.do(*line)
    t.size = (1180, 780)
    for _ in range(4):
        await p.keyboard.press('Escape')
    await t.nav('settings')
    await t.nav('home')
    await expect(p.locator('#say')).to_be_visible()


ALL = [list_by_mouse, list_by_keys, list_under_the_pointer, every_list_fits, list_of_a_button, right_button, menu_at_the_edges, hints, hints_fit, field_by_mouse, field_by_keys, field_with_other_letters, field_with_very_much, while_the_page_changes, letters_with_altgr, number_field, late_answers, words, everything_with_a_hint,
       wheel_and_bar, wheel_in_a_list, press_and_let_go, clicks_heard_late, switch_twice, every_control, files_dropped, files_asked_for_once, sizes, hidden_and_back, changes_while_open, anything]


async def main():
    jobs = [(f'{f.__name__} {s[0][0]}x{s[0][1]} at {s[1]}', f, s) for f in ALL for s in SHAPES]
    if sys.argv[1:]:
        jobs = [j for j in jobs if any(a in j[0] for a in sys.argv[1:])]
    knetpage.patience.update(expect=8, act=12)
    mocks, start, bad, grave, browser = [Mock() for _ in range(WORKERS)], time.time(), [], [], Browser()

    async def one(mock, name, f, shape):
        t, why = T(browser, mock, shape), []
        def because(e):
            where = traceback.extract_tb(e.__traceback__)
            line = next((f'{os.path.basename(s.filename)}:{s.lineno} {s.line}' for s in reversed(where) if s.filename.endswith('own.py')), '')
            why.append(f'{type(e).__name__} {str(e)[:600]}  [{line[:160]}]')
        try:
            await asyncio.wait_for(f(t), 120)
        except Exception as e:
            because(e)
        try:
            if getattr(t, 'context', None):
                await t.close()
        except Exception as e:
            because(e)
        if t.errors:
            why.append(f'the window says: {t.errors[:3]}')
        return '; '.join(why)

    async def worker(mock, queue, wrong):
        while queue:
            job = queue.pop()
            why = await one(mock, *job)
            if why:
                wrong.append(job)
                if re.search(r'ended \(|ended with|inside', why):
                    grave.append(job)
                print(f"{'again' if wrong is first else 'FAIL'} {job[0]}: {why}", flush=True)

    first = []
    try:
        queue = list(reversed(jobs))
        await asyncio.gather(*(worker(m, queue, first) for m in mocks))
        # a PC busy with something else: what failed gets one more try, with more room.
        # Not a window that crashed or was wrong inside: that is a fault however rare it is.
        if first and not os.environ.get('KNET_ONCE'):
            knetpage.patience.update(expect=30, act=60)
            bad.extend(j for j in first if j in grave)
            queue = [j for j in first if j not in grave]
            await asyncio.gather(*(worker(m, queue, bad) for m in mocks[:2]))
        else:
            bad = first
    finally:
        await browser.close()
        for m in mocks:
            m.proc.kill()
    late = [j[0] for j in first if j not in bad]
    if late:
        print(f'{len(late)} only at the second try: ' + ', '.join(late))
    print(f'{len(jobs) - len(bad)} of {len(jobs)} passed in {time.time() - start:.0f} s')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    asyncio.run(main())
