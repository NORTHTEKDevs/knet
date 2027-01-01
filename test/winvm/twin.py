# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# knet's window once more, here and without a screen, for the tests in the test machine: run.py asks it
# where things are in a window of that size and what they look like. Started by run.py.
#
#   a line of JSON comes in, a line goes out:
#   {"open": "free-off", "wide": 1180, "high": 740}     the practice knet in that state, page home
#   {"click": "[data-k=\"nav:settings\"]"}  {"wheel": [x, y, notches]}  {"press": "Control+a"}  {"type": "1081"}
#   {"box": ".big"} -> [left, top, width, height]       {"picture": "<file.bmp>"}
import asyncio, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'test', 'window', 'page'))
import knetpage
from knetpage import Browser, expect
knetpage.patience.update(expect=10, act=10)


async def main():
    mock = subprocess.Popen(['node', os.path.join(ROOT, 'design', 'mock.mjs')], stdout=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    base = mock.stdout.readline().split('#')[0]
    b, p, context = Browser(), None, None

    async def do(ask):
        nonlocal p, context
        what, arg = next(iter(ask.items()))
        if what == 'open':
            if context:
                await context.close()
            context = await b.new_context(viewport={'width': ask['wide'], 'height': ask['high']}, device_scale_factor=1, reduced_motion='reduce')
            p = await context.new_page()
            await p.goto(f'{base}?scenario={arg}#c=mock')
            await expect(p.locator('#say')).to_be_visible()
        elif what == 'click':
            await p.click(arg)
            await p.do('leave')
        elif what == 'press':
            await p.keyboard.press(arg)
        elif what == 'type':
            await p.keyboard.type(arg)
        elif what == 'wheel':
            await p.do('wheel', arg[0], arg[1], arg[2] * 120, 0)
        elif what == 'box':
            n = await p.locator(arg).first.bounding_box()
            return [n['x'], n['y'], n['width'], n['height']]
        elif what == 'picture':
            return await p.do('picture', arg)
        await asyncio.sleep(.4)
        return 1
    loop = asyncio.get_running_loop()
    print('ready', flush=True)
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line.strip():
            break
        try:
            out = {'ok': await do(json.loads(line))}
        except Exception as e:
            out = {'bad': f'{type(e).__name__}: {e}'[:400]}
        print(json.dumps(out), flush=True)
    if context:
        await context.close()
    await b.close()
    mock.kill()

asyncio.run(main())
