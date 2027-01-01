# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The pictures of the front page: knet's real window, drawn without a screen, with made-up data.
#
#   python test/window/pictures.py [part of a name ...]      build test/window/pane first
#
# Writes docs/pictures/<name>.png. Needs Node (design/mock.mjs) and Pillow. The addresses are the
# ones set aside for documentation, the sites are example names, the traffic is invented here.
import asyncio, os, random, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, 'page'))
from PIL import Image, ImageChops, ImageDraw
from knetpage import Browser, expect
OUT = os.path.join(ROOT, 'docs', 'pictures')
SIZE, SCALE, ROUND = (1180, 780), 2, 12
EDGE = (46, 46, 46)


def day(seed):
    """Five minutes of somebody reading, with a download in the middle: bytes a second, down and up."""
    r = random.Random(seed)
    down, up = [9e3] * 300, [4e3] * 300
    def add(at, size, falls, back):
        for i in range(at, 300):
            now = size * falls ** (i - at)
            down[i] += now
            up[i] += now * back
    at = 0
    while at < 300:
        add(at, r.uniform(2.5e5, 2.1e6), r.uniform(.5, .8), .05)
        at += r.randint(4, 19)
    for i in range(128, 176):
        part = min(1, (i - 127) / 6, (177 - i) / 3)
        down[i] += (3.4e6 + 4e5 * r.random()) * part
        up[i] += 1.1e5 * part
    return [round(v * r.uniform(.9, 1.1)) for v in down], [round(v * r.uniform(.8, 1.2)) for v in up]


async def natural(page):
    down, up = day(11)
    down[-3:], up[-3:] = [612000, 871000, 934000], [31000, 42000, 47000]

    async def history(route):
        got = await (await route.fetch()).json()
        await route.fulfill(json={**got, 'down': down, 'up': up})

    async def state(route):
        got = await (await route.fetch()).json()
        got['traffic'].update(down_rate=down[-1], up_rate=up[-1])
        await route.fulfill(json=got)

    # the window works out the speed of each connection from how much it grows
    began, speeds = time.monotonic(), [412e3, 187e3, 96e3, 71e3, 44e3, 38e3, 21e3, 9e3, 5e3]

    async def connections(route):
        got = await (await route.fetch()).json()
        passed = time.monotonic() - began
        for i, c in enumerate(got['open']):
            speed = speeds[i] if i < len(speeds) else 0
            c['down'], c['up'] = round(4e7 / (i + 1) + speed * passed), round(3e6 / (i + 1) + speed * passed / 20)
        await route.fulfill(json=got)
    await page.route('*/api/history', history)
    await page.route('*/api/state', state)
    await page.route('*/api/connections', connections)


async def keep(page, name):
    """The picture as a file, with round corners and a thin edge, so that it stands on light and dark pages."""
    raw = os.path.join(tempfile.gettempdir(), f'knet-picture-{os.getpid()}.bmp')
    assert await page.do('picture', raw.replace('/', '\\')), 'no picture'
    with Image.open(raw) as i:
        picture = i.convert('RGB')
    os.remove(raw)
    big, r = 4, ROUND * SCALE
    w, h = picture.size
    corner = Image.new('L', (w * big, h * big), 0)
    ImageDraw.Draw(corner).rounded_rectangle((0, 0, w * big - 1, h * big - 1), r * big, fill=255)
    inner = Image.new('L', (w * big, h * big), 0)
    ImageDraw.Draw(inner).rounded_rectangle((SCALE * big, SCALE * big, (w - SCALE) * big - 1, (h - SCALE) * big - 1), (r - SCALE) * big, fill=255)
    corner, inner = (m.resize((w, h), Image.LANCZOS) for m in (corner, inner))
    picture = Image.composite(picture, Image.new('RGB', (w, h), EDGE), ImageChops.darker(corner, inner))
    picture.putalpha(corner)
    path = os.path.join(OUT, name + '.png')
    picture.save(path, optimize=True)
    print(f'{name}: {w} x {h}, {os.path.getsize(path) // 1024} KB')


async def go(page, where):
    if where != 'home':
        await page.click(f'[data-k="nav:{where}"]')
        await expect(page.locator('h1')).to_be_visible()
    await page.wait_for_timeout(500)


async def nothing(p):
    pass


async def check(p):
    await p.get_by_role('button', name='Run', exact=True).click()
    await expect(p.locator('#main')).to_contain_text('No leak found')
    await p.wait_for_timeout(400)


PICTURES = {'home': ('free', 'home', nothing), 'off': ('free-off', 'home', nothing), 'servers': ('free', 'servers', nothing),
            'rules': ('free', 'rules', nothing), 'connections': ('free', 'connections', nothing), 'check': ('free-everything', 'tools', check)}


async def main(names):
    os.makedirs(OUT, exist_ok=True)
    mock = subprocess.Popen(['node', os.path.join(ROOT, 'design', 'mock.mjs')], stdout=subprocess.PIPE, text=True)
    base = mock.stdout.readline().split('#')[0]
    browser = Browser()
    try:
        context = await browser.new_context(viewport={'width': SIZE[0], 'height': SIZE[1]}, device_scale_factor=SCALE, reduced_motion='reduce')
        for name, (scenario, page, act) in PICTURES.items():
            if names and not any(n in name for n in names):
                continue
            p = await context.new_page()
            await natural(p)
            await p.goto(f'{base}?scenario={scenario}#c=mock')
            await expect(p.locator('#say')).to_be_visible()
            await p.wait_for_timeout(3500)
            await go(p, page)
            await act(p)
            await keep(p, name)
            await p.close()
    finally:
        await browser.close()
        mock.kill()

asyncio.run(main(sys.argv[1:]))
