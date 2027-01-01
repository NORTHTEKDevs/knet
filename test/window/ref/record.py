# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Records what the web page of knet 0.4 (design/web) shows, as the measure for knet's own
# window: for many states the answers it was drawn from, its own small state, the page tree,
# every box and the computed styles.
#   python test/window/ref/record.py [--only part,part] [--out folder] [--pictures] [--if-needed]
# Without --pictures about 2,500 states into out/. With it some of them into pics/, each with
# what Edge painted (for test/window/draw), at the scale PICTURES gives. --if-needed: only when
# something they are made of has changed since the last time. All take about ten minutes.
import asyncio, glob, hashlib, json, os, re, subprocess, sys, time
from playwright.async_api import async_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SEE = open(os.path.join(HERE, 'see.js'), encoding='utf-8').read()
APP = open(os.path.join(ROOT, 'design', 'web', 'app.js'), encoding='utf-8').read()


def arg(name, other):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else other


WITH_PICTURES = '--pictures' in sys.argv
OUT = arg('--out', os.path.join(HERE, 'pics' if WITH_PICTURES else 'out'))
ONLY = [x for x in arg('--only', '').split(',') if x]
PICTURES = {
    1: ['home-free-1180', 'home-ways-1180', 'rules-long-900', 'tools-on-900', 'home-on-740', 'connections-long-740'],
    1.25: ['home-on-1440', 'home-on-900', 'home-free-many-1440', 'home-free-off-1440', 'home-blocked-1180', 'home-trial-1180', 'home-approve-1180', 'home-everything-1180', 'home-long-900', 'home-hostile-1180',
           'home-failed-1180', 'home-first-1180', 'home-asking-1180', 'home-connecting-1180', 'home-lost-1180', 'home-break-900', 'home-free-loading-900', 'home-leftover-1180', 'home-gone-1180', 'home-proxy-changed-1180', 'home-free-none-1180', 'home-trial-ending-900', 'home-helper-stopped-1180',
           'connections-many-1180', 'connections-long-1440', 'connections-empty-1180', 'servers-free-1180', 'servers-ways-1180', 'addresses-on-1180', 'rules-on-1180', 'settings-on-1180', 'events-on-1180', 'events-long-900', 'tools-on-1180', 'layer-on-1180'],
    1.5: ['home-free-1440', 'servers-long-900', 'connections-hostile-900', 'settings-long-1180', 'layer-free-off-900'],
    2: ['home-off-1180', 'addresses-long-900', 'settings-free-900', 'events-free-900'],
}
# Nothing of the page moves on between looking at it and taking its picture.
STILL = '''(() => {
  const once = setTimeout, every = setInterval, get = fetch;
  window.__still = false;
  window.setTimeout = (f, ms, ...a) => { const run = () => window.__still ? once(run, 20) : f(...a); return once(run, ms); };
  window.setInterval = (f, ms, ...a) => every(() => { if (!window.__still) f(...a); }, ms);
  window.fetch = async (...a) => { const r = await get(...a); while (window.__still) await new Promise((g) => once(g, 20)); return r; };
})()'''
WIDE, MID, SMALL, TINY = (1440, 900), (1180, 780), (900, 600), (740, 400)
sys.stdout.reconfigure(encoding='utf-8', errors='replace')


def stamp():
    """What the recordings are made of."""
    h = hashlib.sha256()
    web = [f for f in glob.glob(os.path.join(ROOT, 'design', 'web', '**', '*'), recursive=True) if os.path.isfile(f)]
    for f in sorted(web) + [os.path.join(ROOT, *p.split('/')) for p in ('design/mock.mjs', 'ui/app.css', 'ui/fonts/inter.woff2', 'test/window/ref/see.js')]:
        h.update(os.path.basename(f).encode() + b'\0' + open(f, 'rb').read().replace(b'\r\n', b'\n') + b'\0')
    return h.hexdigest() + (f' {PICTURES}' if WITH_PICTURES else '')


def has_stamp():
    try:
        return open(os.path.join(OUT, 'stamp.txt'), encoding='utf-8').read() == stamp()
    except OSError:
        return False


class Mock:
    def __init__(self):
        self.proc = subprocess.Popen(['node', os.path.join(ROOT, 'design', 'mock.mjs')], stdout=subprocess.PIPE, text=True)
        self.base = self.proc.stdout.readline().split('#')[0]


async def with_see(page):
    async def give(route):
        await route.fulfill(status=200, content_type='text/javascript; charset=utf-8', body=APP + SEE)
    await page.route('**/app.js', give)


# What is done after a scenario has settled: (name, code run inside the page, wait in ms).
def goto(page):
    return f"go('{page}'), refresh()"


SEL = "(ui.sel = %s, render())"
HOME = [
    *[(f'menu-{m}', f"document.querySelector('[data-k=\"menu:{m}\"]') ? (ui.menu = null, ACT.menu('{m}'), refresh()) : 0") for m in ['server', 'mode', 'choice', 'move', 'pause']],
    ('find', "(ui.menu = 'server', ui.find = 'ja', render())"), ('find-none', "(ui.find = 'zzz', render())"), ('find-end', "(ui.menu = null, ui.find = '', render())"),
    *[(f'station-{s}', SEL % f"{{ type: 'station', id: '{s}' }}") for s in ['laptop', 'provider', 'server', 'site']],
    ('how', SEL % "{ type: 'how' }"), ('program', SEL % "{ type: 'program', name: (D.conns?.open[0] || { program: 'chrome' }).program }"),
    ('subject', SEL % "{ type: 'site', name: (D.conns?.open[0] || { host: 'example.com' }).host }"), ('table', "(ui.sel = null, ui.table = true, render())"),
    ('hover', "(ui.table = false, ui.hover = 120, render())"), ('hover-end', "(ui.hover = 290, render())"), ('hold', "(ui.hover = null, ui.hold = rowsNow().map((r) => +r.dataset.row), render())"),
    ('plain', "(ui.hold = null, render())"),
]
PAGES = {
    'connections': [('ended', "(ui.filter = 'ended', render())"), ('blocked', "(ui.filter = 'blocked', render())"), ('all', "(ui.filter = 'all', render())"), ('q', "(ui.q = 'exam', render())"), ('q-none', "(ui.q = 'zzzz', render())"),
                    ('open', "(ui.q = '', ui.filter = 'open', render())"), ('conn', SEL % "D.conns?.open[0] ? { type: 'conn', id: D.conns.open[0].id } : null"), ('program', SEL % "D.conns?.open[0] ? { type: 'program', name: D.conns.open[0].program } : null"),
                    ('hold', "(ui.sel = null, ui.hold = rowsNow().map((r) => +r.dataset.row), render())"), ('changed', "(ui.hold = null, D.conns?.open[1] ? setRule('site', D.conns.open[1].host, 'direct') : 0)")],
    'addresses': [('more', "(document.querySelectorAll('[data-act=more]').forEach((b) => { ui.more[b.dataset.arg] = true; }), render())")],
    'servers': [('sure', "(() => { const b = document.querySelector('[data-act=sure]'); if (b) { ui.sure = b.dataset.arg; render(); } })()"), ('renaming', "(ui.sure = null, D.servers?.[1] ? ACT.renameStart(D.servers[1].id) : 0)"),
                *[(f'add-{a}', f"(ui.renaming = null, ui.sel = null, ui.add = '{a}', render())") for a in ['code', 'way', 'rent', 'install']],
                ('pair-error', "(ui.add = 'code', ui.pairError = 'This code is not complete. Copy the whole line.', ui.form.code = 'knet:abc', render())"),
                ('way-error', "(ui.add = 'way', ui.pairError = '', ui.wayError = ['a.conf: This is not a WireGuard or OpenVPN file.', 'b.ovpn: This is not a WireGuard or OpenVPN file.'], render())"),
                ('login', "(ui.wayError = [], ui.login = [{ text: 'x', name: 'Switzerland' }, { text: 'y', name: 'Japan' }], render())"), ('login-error', "(ui.loginError = 'The server did not take this user name and password.', ui.busy = 'login', render())"),
                ('tested', "(ui.login = null, ui.loginError = '', ui.busy = null, ui.add = '', D.servers ? ACT.test(D.servers[D.servers.length - 1].id) : 0)"), ('find', "(ui.find = 'j', render())"), ('find-end', "(ui.find = '', render())")],
    'rules': [('sure', "(() => { const b = document.querySelector('#main [data-act=sure]'); if (b) { ui.sure = b.dataset.arg; render(); } })()"), ('more', "(ui.sure = null, document.querySelectorAll('[data-act=more]').forEach((b) => { ui.more[b.dataset.arg] = true; }), render())"), ('busy', "(ui.busy = 'trackers', render())"), ('calm', "(ui.busy = null, render())")],
    'events': [],
    'settings': [('more', "(document.querySelectorAll('[data-act=more]').forEach((b) => { ui.more[b.dataset.arg] = true; }), render())"), ('dns', "(ui.otherDns = true, render())"), ('dns-end', "(ui.otherDns = false, ui.sure = 'quit:', render())"), ('calm', "(ui.sure = null, render())")],
}
TOOLS = ['leaks', 'speed', 'addresses', 'devices', 'ports', 'dns', 'trace', 'ping']
LAYER = [
    ('palette', "ACT.palette()"), ('palette-q', "(() => { const i = document.querySelector('.pal input'); if (i) { i.value = 'free'; i.dispatchEvent(new Event('input')); } })()"),
    ('palette-none', "(() => { const i = document.querySelector('.pal input'); if (i) { i.value = 'qqqq'; i.dispatchEvent(new Event('input')); } })()"),
    ('strangers', "(document.querySelector('#layer').replaceChildren(), void ACT.strangers())"), ('strangers-ask', "(document.querySelector('#layer').replaceChildren(), void strangers('Japan', true))"), ('riseup', "(document.querySelector('#layer').replaceChildren(), void riseup())"),
    ('toast', "(document.querySelector('#layer').replaceChildren(), toast('Copied.'))"), ('toast-undo', "toast('example.com goes direct and shows your home address from now on.', () => 0)"),
    ('toast-bad', "toast('Windows did not allow copying. Select the text and press Ctrl C.', null, true)"),
    ('toast-offer', "toast('Next time knet turns on, sites see the country that answers quickest, outside the United States.', null, false, ['Turn on', 'connect'])"),
]
MENUS = ['on', 'free', 'free-off', 'free-volunteer', 'free-volunteer-off', 'free-many', 'free-loading', 'free-old', 'free-failed', 'practice', 'timer', 'ways', 'everything', 'bare', 'break', 'long', 'hostile', 'off', 'free-everything', 'blocked', 'approve', 'trial']
OTHERS = ['on', 'free', 'free-off', 'free-volunteer', 'free-many', 'free-old', 'free-failed', 'practice', 'everything', 'timer', 'ways', 'ways-off', 'bare', 'gone', 'many', 'long', 'hostile', 'empty', 'first', 'local', 'approve', 'trial', 'proxy-changed', 'break', 'failed']


class Recorder:
    def __init__(self, browser, mock):
        self.browser, self.mock, self.n, self.bad = browser, mock, 0, []

    async def open(self, scenario, size, scale=1):
        self.context = await self.browser.new_context(viewport={'width': size[0], 'height': size[1]}, bypass_csp=True, reduced_motion='reduce', locale='en-US', device_scale_factor=scale, permissions=['clipboard-read', 'clipboard-write'])
        if WITH_PICTURES:
            await self.context.add_init_script(STILL)
        self.p = await self.context.new_page()
        self.p.on('pageerror', lambda e: self.bad.append(str(e)))
        await with_see(self.p)
        await self.p.goto(f'{self.mock.base}?scenario={scenario}#c=mock')
        await self.p.wait_for_function('window.__knet && document.querySelector("#say, .notice")')
        for _ in range(2):
            await self.p.evaluate("Promise.race([__knet.run('refresh()'), new Promise((r) => setTimeout(r, 3000))])")
        await self.p.evaluate('document.fonts.ready.then(() => 1)')

    async def do(self, code):
        await self.p.evaluate("(c) => Promise.race([Promise.resolve(__knet.run(c)).then(() => 1), new Promise((r) => setTimeout(() => r(0), 3000))])", code)
        await self.p.wait_for_timeout(60)

    async def keep(self, name, style=True):
        if WITH_PICTURES:
            await self.p.evaluate('() => { window.__still = true; }')
            await self.p.wait_for_timeout(40)
        got = await self.p.evaluate('(s) => __knet.see(s)', style)
        got = {'name': name, **got}
        self.n += 1
        file = os.path.join(OUT, re.sub(r'[^a-z0-9.-]+', '_', name.lower()))
        with open(file + '.json', 'w', encoding='utf-8', newline='\n') as f:
            json.dump(got, f, ensure_ascii=False, separators=(',', ':'))
        if WITH_PICTURES:
            await self.p.screenshot(path=file + '.png', caret='hide')
            await self.p.evaluate('() => { window.__still = false; }')

    async def close(self):
        await self.context.close()


async def group(rec, name, scenario, size, steps, page=None):
    scale = next((s for s, names in PICTURES.items() if name in names), 0) if WITH_PICTURES else 1
    if ONLY and not any(o in name for o in ONLY) or not (scale or ONLY):
        return
    await rec.open(scenario, size, scale or 1.25)
    try:
        if page:
            await rec.do(goto(page))
            await rec.do('refresh()')
        await rec.keep(name)
        for step, code in steps:
            await rec.do(code)
            await rec.keep(f'{name}-{step}')
    except Exception as e:
        rec.bad.append(f'{name}: {str(e)[:300]}')
    finally:
        await rec.close()


def groups():
    names = re.search(r'SCENARIOS = \[(.*?)\];', open(os.path.join(ROOT, 'design', 'mock.mjs'), encoding='utf-8').read(), re.S).group(1)
    names = re.findall(r"'([a-z-]+)'", names)
    for s in names:
        for size in [MID, SMALL, WIDE]:
            steps = HOME if s in MENUS and (size != WIDE or s in ['on', 'free', 'free-many', 'free-off']) else []
            yield f'home-{s}-{size[0]}', s, size, steps, None
    for s in OTHERS:
        for page, steps in PAGES.items():
            for size in [MID, SMALL] + ([WIDE] if s in ['free', 'many', 'on', 'long'] else []):
                yield f'{page}-{s}-{size[0]}', s, size, steps if s in ['on', 'free', 'free-many', 'free-off', 'practice', 'long', 'ways', 'many', 'hostile'] else [], page
    for s in ['on', 'free', 'free-off', 'bare', 'practice', 'long']:
        for size in [MID, SMALL]:
            steps = [(t, f"(ui.tool = '{t}', render())") for t in TOOLS]
            steps += [(t + '-ran', f"(ui.form['t{t}'] = 'example.com', runTool('{t}'), new Promise((r) => {{ const f = () => D.jobs['{t}']?.state === 'running' ? setTimeout(f, 100) : r(1); f(); }}))") for t in TOOLS]
            yield f'tools-{s}-{size[0]}', s, size, steps, 'tools'
    # half or a quarter of a small display
    for s in ['on', 'free', 'long']:
        yield f'home-{s}-740', s, TINY, HOME[:5], None
        for page in PAGES:
            yield f'{page}-{s}-740', s, TINY, [], page
        yield f'tools-{s}-740', s, TINY, [], 'tools'
    for s in ['on', 'free-off']:
        for size in [MID, SMALL]:
            yield f'layer-{s}-{size[0]}', s, size, LAYER, None


async def main():
    if '--if-needed' in sys.argv and has_stamp():
        print('nothing they are made of has changed')
        return
    os.makedirs(OUT, exist_ok=True)
    start, mocks = time.time(), [Mock() for _ in range(int(os.environ.get('KNET_WORKERS', '3')))]
    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(channel='msedge', headless=True, ignore_default_args=['--hide-scrollbars'], args=['--disable-gpu', '--disable-gpu-compositing', '--enable-font-subpixel-positioning', '--font-render-hinting=none'] + (['--disable-lcd-text'] if WITH_PICTURES else []))
            recs, todo = [Recorder(browser, m) for m in mocks], list(groups())

            async def work(rec):
                while todo:
                    await group(rec, *todo.pop(0))
            await asyncio.gather(*(work(r) for r in recs))
            print(sum(r.n for r in recs), 'states kept')
            bad = [b for r in recs for b in r.bad]
            for b in bad[:40]:
                print('trouble:', b)
            if not ONLY and not bad:
                # a state that is no longer recorded is no measure any more
                for name in os.listdir(OUT):
                    old = os.path.join(OUT, name)
                    if name != 'stamp.txt' and os.path.isfile(old) and os.path.getmtime(old) < start - 5:
                        os.remove(old)
                        print('no longer recorded:', name)
                with open(os.path.join(OUT, 'stamp.txt'), 'w', encoding='utf-8') as f:
                    f.write(stamp())
            if bad:
                sys.exit(1)
            await browser.close()
    finally:
        for m in mocks:
            m.proc.kill()
    print(f'{time.time() - start:.0f} s')


asyncio.run(main())
