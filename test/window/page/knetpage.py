# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# knet's own window for tests written against a browser: the part of Playwright's page, locator
# and expect that test/ui/test_ui.py uses, over drive.exe (test/window/pane) and dom.mjs.
# Against the practice knet (design/mock.mjs), or the program itself (test/app/page_test.py).
#
# Nothing here pretends: a click is the pointer going there and the button going down and up, a
# fill is typing, a choice is opened and clicked in the window's own list, a file is chosen in
# what Windows would show. What stands between the window and the practice knet is a relay, so
# that a test can look at the questions and answer them itself.
import asyncio, fnmatch, json, os, re, shutil, subprocess, tempfile, time, http.client, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
BUILT = [os.path.join(ROOT, 'test', 'window', 'pane', 'out', n) for n in ('drive.exe', 'drive-fast.exe')]
DRIVE = os.environ.get('KNET_DRIVE') or max(filter(os.path.exists, BUILT), key=os.path.getmtime, default=BUILT[0])
LOW = subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == 'nt' else 0
STEP = 0.04
patience = {'expect': 30.0, 'act': 60.0}

KEYS = {'Enter': 13, 'Escape': 27, 'Tab': 9, 'Backspace': 8, 'Delete': 46, 'Insert': 45, 'Space': 32, 'Home': 36, 'End': 35, 'PageUp': 33, 'PageDown': 34, 'ArrowLeft': 37, 'ArrowUp': 38, 'ArrowRight': 39, 'ArrowDown': 40, 'ContextMenu': 93}
KEYS.update({f'F{i}': 111 + i for i in range(1, 13)})
SIGNS = {'/': (191, 0), '?': (191, 4), '.': (190, 0), ',': (188, 0), '-': (189, 0), ' ': (32, 0), ':': (186, 4), ';': (186, 0)}
HOLD = {'Shift': (16, 4), 'Control': (17, 8), 'Alt': (18, 16)}


def wanted(text):
    if text is None:
        return None
    if isinstance(text, re.Pattern):
        return ['re', text.pattern, 'i' if text.flags & re.I else '']
    return ['is', text]


def flat(s):
    return re.sub(r'\s+', ' ', s.replace('\u200b', '')).strip()


class Pipe:
    """A program that answers each line with one line."""
    def __init__(self, *words, env=None):
        self.words, self.env, self.proc, self.lock, self.owed = words, env, None, asyncio.Lock(), 0

    async def ask(self, line):
        async with self.lock:
            if not self.proc:
                self.proc = await asyncio.create_subprocess_exec(*self.words, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, limit=2 ** 26, creationflags=LOW)
            self.proc.stdin.write(line + b'\n')
            self.owed += 1
            try:
                await self.proc.stdin.drain()
                while True:
                    got = await self.proc.stdout.readline()
                    self.owed -= 1
                    # one before this one was given up by who asked: its answer is not ours
                    if not self.owed or not got:
                        break
            except (ConnectionError, OSError):
                got = b''
            if not got:
                await self.proc.wait()
                raise AssertionError(f'{os.path.basename(self.words[0])} ended ({self.proc.returncode}): ' + (await self.proc.stderr.read()).decode(errors='replace')[-600:])
            return got.rstrip(b'\r\n')

    async def end(self):
        if self.proc:
            self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(), 10)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        return self.proc.returncode if self.proc else 0


class Dom:
    def __init__(self):
        self.pipe, self.n = Pipe('node', os.path.join(HERE, 'dom.mjs')), 0

    async def ask(self, page, op, raw=None, **more):
        self.n += 1
        line = json.dumps({'id': self.n, 'page': page, 'op': op, **more}).encode()
        if raw:
            line = line[:-1] + b',"tree":' + raw + b'}'
        out = json.loads(await self.pipe.ask(line))
        if 'bad' in out:
            raise AssertionError(out['bad'])
        return out['ok']


class Request:
    def __init__(self, url, method, headers, body):
        self.url, self.method, self.headers, self.body = url, method, headers, body

    @property
    def post_data(self):
        return self.body.decode() if self.body else None


class Answer:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body_ = status, headers, body

    async def json(self):
        return json.loads(self.body_)


class Route:
    def __init__(self, page, request, writer):
        self.page, self.request, self.writer, self.done = page, request, writer, asyncio.Event()

    async def fetch(self):
        return await asyncio.get_running_loop().run_in_executor(None, self.page.pass_on, self.request)

    async def fulfill(self, response=None, status=None, json=Ellipsis, body=None):
        if json is not Ellipsis:
            body = __import__('json').dumps(json).encode()
        elif body is None:
            body = response.body_ if response else b''
        await self.page.reply(self.writer, status or (response.status if response else 200), body)
        self.done.set()

    async def abort(self):
        self.writer.close()
        self.done.set()


class Expected:
    def __init__(self, page, glob):
        self.page, self.glob, self.future = page, glob, asyncio.get_running_loop().create_future()

    @property
    def value(self):
        return self.future

    async def __aenter__(self):
        self.page.awaited.append(self)
        return self

    async def __aexit__(self, kind, *rest):
        try:
            if kind is None:
                await asyncio.wait_for(asyncio.shield(self.future), patience['expect'])
        except asyncio.TimeoutError:
            raise AssertionError(f'no request to {self.glob}')
        finally:
            self.page.awaited.remove(self)


class Keyboard:
    def __init__(self, page):
        self.page = page

    async def press(self, what):
        parts = what.split('+') if what != '+' else ['+']
        marks, down = 0, []
        for h in parts[:-1]:
            code, bit = HOLD[h]
            marks |= bit
            down.append(code)
            await self.page.do('key', code, marks, 0)
        key = parts[-1]
        letter = None
        if key in KEYS:
            code = KEYS[key]
            letter = {13: 13, 32: 32, 8: 8, 27: 27, 9: 9}.get(code)
        elif key in SIGNS:
            code, more = SIGNS[key]
            marks |= more
            letter = ord(key)
        else:
            code, letter = ord(key.upper()), ord(key)
            if key.isalpha() and key.isupper() and not marks:
                marks |= 4
        if letter and marks & 8 and not marks & 16:
            letter = letter & 31 if chr(letter).isalpha() else None
        await self.page.do('key', code, marks, 0)
        if letter:
            await self.page.do('letter', letter, 0)
        await self.page.do('keyup', code)
        for code in reversed(down):
            await self.page.do('keyup', code)
        await self.page.on_its_way()

    async def type(self, text):
        for c in text:
            if c.isascii() and (c.isalnum() or c in SIGNS):
                await self.press(c)
            else:
                await self.page.do('letter', ord(c), 0)


class Mouse:
    def __init__(self, page):
        self.page = page

    def at(self, x, y):
        s = self.page.scale
        return int(x * s), int(y * s)

    async def move(self, x, y):
        await self.page.do('move', *self.at(x, y))

    async def click(self, x, y, which=0, again=False):
        """One click; it is the second half of a double click only with `again`."""
        x, y = self.at(x, y)
        if not again:
            await self.page.do('apart')
        await self.page.do('move', x, y)
        await self.page.do('down', x, y, which, 1 << which)
        await self.page.do('up', x, y, which, 0)
        await self.page.on_its_way()


class Locator:
    def __init__(self, page, chain):
        self.page, self.chain = page, chain

    def more(self, *steps):
        return Locator(self.page, self.chain + [list(s) for s in steps])

    def locator(self, sel, has_text=None):
        return self.more(('css', sel)).filter(has_text=has_text)

    def filter(self, has=None, has_text=None):
        out = self
        if has is not None:
            out = out.more(('has', has.chain))
        if has_text is not None:
            out = out.more(('text', wanted(has_text)))
        return out

    def get_by_role(self, role, name=None, exact=False):
        return self.more(('role', role, wanted(name), exact))

    def get_by_label(self, text, exact=False):
        return self.more(('label', wanted(text), exact))

    def nth(self, i):
        return self.more(('nth', i))

    first = property(lambda self: self.nth(0))
    last = property(lambda self: self.nth(-1))

    def __repr__(self):
        return ' >> '.join(' '.join(str(x) for x in s if x is not None) for s in self.chain)

    async def all(self):
        await self.page.look()
        return await self.page.dom.ask(self.page.id, 'find', chain=self.chain)

    async def one(self, there=True, seconds=None):
        """The element, waited for."""
        end = time.monotonic() + (seconds or patience['act'])
        while True:
            got = await self.all()
            if len(got) > 1:
                raise AssertionError(f'strict: {len(got)} of {self}')
            if got:
                return got[0]
            if time.monotonic() > end:
                raise AssertionError(f'never there: {self}')
            await asyncio.sleep(STEP)

    async def count(self):
        return len(await self.all())

    async def text_content(self):
        return (await self.one())['text']

    async def inner_text(self):
        return (await self.one())['shown']

    async def get_attribute(self, name):
        return (await self.one())['attrs'].get(name)

    async def all_text_contents(self):
        return [n['text'] for n in await self.all()]

    async def bounding_box(self):
        n = await self.one()
        return dict(zip(('x', 'y', 'width', 'height'), n['box'])) if n['seen'] else None

    async def evaluate(self, script):
        return await self.page.evaluate(script, key=(await self.one())['key'])

    async def ready(self, position=None):
        """In view, still, enabled and on top there: where the pointer has to go."""
        end, had, why = time.monotonic() + patience['act'], None, ''
        while True:
            n = await self.one()
            if not n['seen']:
                why = 'not visible'
            elif not n['enabled']:
                why = 'disabled'
            else:
                await self.page.do('show', n['key'])
                m = await self.one()
                x, y, w, h = m['box']
                if m['box'] != had:
                    why, had = 'moving', m['box']
                    continue
                x, y = (x + position['x'], y + position['y']) if position else (x + w / 2, y + h / 2)
                hit, _ = await self.page.do('at', *self.page.mouse.at(x, y))
                if await self.page.dom.ask(self.page.id, 'inside', key=hit, top=m['key']):
                    return m, x, y
                why = 'something lies on it'
            if time.monotonic() > end:
                raise AssertionError(f'{why}: {self}')
            await asyncio.sleep(STEP)

    async def click(self, button='left', position=None):
        _, x, y = await self.ready(position)
        await self.page.mouse.click(x, y, {'left': 0, 'right': 1, 'middle': 2}[button])

    async def hover(self):
        _, x, y = await self.ready()
        await self.page.mouse.move(x, y)

    async def focus(self):
        await self.page.do('focus', (await self.one())['key'])

    async def give_keyboard(self):
        n = await self.one()
        if not n['focus']:
            await self.page.do('focus', n['key'])
        return n

    async def press(self, key):
        await self.give_keyboard()
        await self.page.keyboard.press(key)

    async def press_sequentially(self, text):
        await self.give_keyboard()
        await self.page.keyboard.type(text)

    async def fill(self, text):
        n, _, _ = await self.ready()
        await self.give_keyboard()
        await self.page.do('all', n['key'])
        if text:
            await self.page.do('type', text)
        elif n['value']:
            await self.page.keyboard.press('Delete')

    async def select_option(self, value):
        n = await self.one()
        at = [i for i, (v, words) in enumerate(n['options']) if value in (v, words)]
        assert at, f'{value} is no choice of {self}'
        await self.click()
        await self.page.locator(f'.drop [data-line="{at[0]}"]').click()

    async def set_input_files(self, files):
        await self.page.do('files', '\n'.join(self.page.keep_files([(f['name'], f['buffer']) for f in files])))
        await self.click()


class Page:
    count = 0

    def __init__(self, dom, base, size, scale, calm):
        Page.count += 1
        self.id, self.dom, self.base, self.size, self.scale, self.calm = Page.count, dom, base, size, scale, calm
        self.keyboard, self.mouse = Keyboard(self), Mouse(self)
        self.routes, self.awaited, self.heard, self.drive, self.server, self.drawn, self.live, self.ticking = [], [], {'request': [], 'response': [], 'console': [], 'pageerror': []}, None, None, None, False, None
        self.folder, self.tasks, self.facts, self.open = tempfile.mkdtemp(prefix='knet-page-'), set(), {}, {}

    url = property(lambda self: self.base)

    def on(self, what, f):
        self.heard[what].append(f)

    # ---- the window itself
    async def goto(self, url):
        parts = urllib.parse.urlsplit(url)
        asked = urllib.parse.parse_qs(parts.query)
        self.base = f'{parts.scheme}://{parts.netloc}/'
        if 'scenario' in asked:
            await asyncio.get_running_loop().run_in_executor(None, lambda: urllib.request.urlopen(f'{self.base}mock/set?scenario={asked["scenario"][0]}').read())
        self.code = parts.fragment[2:] if parts.fragment.startswith('c=') else ''
        await self.start()

    async def reload(self):
        """There is no loading again; the window is closed and knet opens it anew."""
        self.code = 'mock'
        await self.start()

    async def start(self):
        await self.stop()
        if not self.server:
            self.server = await asyncio.start_server(self.relay, '127.0.0.1', 0)
        port = self.server.sockets[0].getsockname()[1]
        w, h = (round(v * self.scale) for v in self.size)
        self.drive = Pipe(DRIVE, os.path.join(ROOT, 'ui').replace('/', '\\'), str(port), self.code, str(w), str(h), str(round(96 * self.scale)), env={**os.environ, 'KNET_TEST': self.folder})
        self.drawn = None
        await self.dom.ask(self.id, 'open', base=self.base)
        await self.do('calm', 1 if self.calm else 0)

    async def stop(self):
        if self.ticking:
            self.ticking.cancel()
            self.ticking = None
        self.live = False
        if self.drive:
            drive, self.drive = self.drive, None
            try:
                facts = json.loads(await drive.ask(b'["facts"]'))
                for line in filter(None, facts['trouble'].split('\n')):
                    for f in self.heard['pageerror']:
                        f(line)
            finally:
                code = await drive.end()
            if code:
                for f in self.heard['pageerror']:
                    f(f'the window ended with {code}')
            await self.dom.ask(self.id, 'close')

    async def close(self):
        try:
            await self.stop()
        finally:
            for t in list(self.tasks):
                t.cancel()
            if self.server:
                self.server.close()
            shutil.rmtree(self.folder, ignore_errors=True)

    async def do(self, *command):
        return json.loads(await self.drive.ask(json.dumps(command).encode()))

    async def look(self, new=False):
        """The tree as it is now, for dom.mjs. Nothing drawn since the last time: that one still holds."""
        self.facts = json.loads(await self.drive.ask(b'["facts"]'))
        if new or self.facts['drawn'] != self.drawn:
            self.facts = await self.dom.ask(self.id, 'tree', raw=await self.drive.ask(b'["tree"]'))
            self.drawn = self.facts['drawn']
            assert not self.facts.get('wrong'), f"inside the window: {self.facts['wrong']}"

    async def on_its_way(self):
        """What a click or a key made the window ask has reached the practice knet."""
        end = time.monotonic() + 1
        while time.monotonic() < end:
            self.facts = json.loads(await self.drive.ask(b'["facts"]'))
            if self.facts['asked'] <= len(self.open) and all(time.monotonic() > since + .03 for since in self.open.values()):
                break
            await asyncio.sleep(.005)

    def keep_files(self, files):
        out = []
        for name, data in files:
            folder = tempfile.mkdtemp(dir=self.folder)
            out.append(os.path.join(folder, name))
            with open(out[-1], 'wb') as f:
                f.write(data)
        return out

    # ---- what a test asks of it
    def locator(self, sel, has_text=None):
        return Locator(self, []).locator(sel, has_text)

    def get_by_role(self, *a, **k):
        return Locator(self, []).get_by_role(*a, **k)

    def get_by_label(self, *a, **k):
        return Locator(self, []).get_by_label(*a, **k)

    async def click(self, sel, **how):
        await self.locator(sel).first.click(**how)

    async def wait_for_timeout(self, ms):
        await asyncio.sleep(ms / 1000)

    async def evaluate(self, script, arg=Ellipsis, key=None):
        await self.look(new=True)
        more = {} if arg is Ellipsis else {'arg': arg, 'has': True}
        got = await self.dom.ask(self.id, 'eval', script=script, key=key, **more)
        for what, *rest in got['todo']:
            if what == 'drop':
                await self.do('drop', '\n'.join(self.keep_files([(name, text.encode()) for name, text in rest[0]])))
            else:
                await self.do(what, *rest)
        if got['live'] and not self.ticking:
            self.ticking = asyncio.create_task(self.tick())
        return got['value']

    async def tick(self):
        while True:
            await self.look()
            await asyncio.sleep(STEP)

    # ---- between the window and the practice knet
    async def route(self, glob, handler):
        self.routes.insert(0, (glob, handler))

    async def unroute(self, glob):
        self.routes = [r for r in self.routes if r[0] != glob]

    async def unroute_all(self, behavior=None):
        self.routes = []

    def expect_request(self, glob):
        return Expected(self, glob)

    def pass_on(self, r):
        at = urllib.parse.urlsplit(r.url)
        c = http.client.HTTPConnection(at.hostname, at.port, timeout=60)
        try:
            c.request(r.method, at.path + ('?' + at.query if at.query else ''), r.body or None, {**{k: v for k, v in r.headers.items() if k not in ('host', 'connection', 'content-length')}, 'Host': at.netloc})
            a = c.getresponse()
            return Answer(a.status, dict(a.getheaders()), a.read())
        finally:
            c.close()

    async def reply(self, writer, status, body):
        try:
            writer.write(f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def relay(self, reader, writer):
        me = asyncio.current_task()
        self.tasks.add(me)
        try:
            while True:
                head = (await reader.readuntil(b'\r\n\r\n')).decode('latin1').split('\r\n')
                method, path, _ = head[0].split(' ')
                headers = {k.lower(): v.strip() for k, v in (line.split(':', 1) for line in head[1:] if line)}
                body = await reader.readexactly(int(headers.get('content-length', 0)))
                r = Request(self.base.rstrip('/') + path, method, headers, body)
                self.open[me] = time.monotonic()
                for f in self.heard['request']:
                    f(r)
                for e in self.awaited:
                    if fnmatch.fnmatchcase(r.url, e.glob) and not e.future.done():
                        e.future.set_result(r)
                handler = next((h for g, h in self.routes if fnmatch.fnmatchcase(r.url, g)), None)
                if handler:
                    route = Route(self, r, writer)
                    got = handler(route)
                    if got is not None:
                        await got
                    await route.done.wait()  # one that never says anything leaves the question open
                    if writer.is_closing():
                        return
                else:
                    a = await asyncio.get_running_loop().run_in_executor(None, self.pass_on, r)
                    for f in self.heard['response']:
                        f(r, a)
                    await self.reply(writer, a.status, a.body_)
                self.open.pop(me, None)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, http.client.HTTPException):
            pass  # the window has gone, or the practice knet plays one that is
        finally:
            self.open.pop(me, None)
            self.tasks.discard(me)
            writer.close()


class Context:
    def __init__(self, browser, viewport=None, device_scale_factor=1, reduced_motion=None, permissions=None):
        self.browser, self.pages = browser, []
        self.how = ((viewport or {'width': 1180, 'height': 780}), device_scale_factor, reduced_motion == 'reduce')

    def set_default_timeout(self, ms):
        patience['act'] = ms / 1000

    async def new_page(self):
        size, scale, calm = self.how
        self.pages.append(Page(self.browser.dom, '', (size['width'], size['height']), scale, calm))
        return self.pages[-1]

    async def close(self):
        for p in self.pages:
            await p.close()


class Browser:
    """Stands where the browser stood: opens windows of knet."""
    def __init__(self):
        self.dom = Dom()

    async def new_context(self, **how):
        return Context(self, **how)

    async def close(self):
        await self.dom.pipe.end()


# ---------- what is expected of an element, waited for ----------
class Expect:
    def __init__(self, what):
        self.what = what

    async def until(self, says, test, timeout=None, none=False):
        end, have = time.monotonic() + (timeout / 1000 if timeout else patience['expect']), None
        while True:
            got = await self.what.all()
            if len(got) > 1 and not none:
                raise AssertionError(f'strict: {len(got)} of {self.what}')
            good, have = test(got) if none else test(got[0]) if got else (False, 'not there')
            if good:
                return
            if time.monotonic() > end:
                raise AssertionError(f'{self.what} {says}, but: {str(have)[:400]}')
            await asyncio.sleep(STEP)

    @staticmethod
    def match(have, text, whole):
        if isinstance(text, re.Pattern):
            return bool(text.search(have))
        return have == flat(text) if whole else flat(text) in have

    async def to_be_visible(self, timeout=None):
        await self.until('should show', lambda n: (n['seen'], 'hidden'), timeout)

    async def to_be_attached(self, timeout=None):
        await self.until('should be there', lambda n: (True, ''), timeout)

    async def to_be_focused(self, timeout=None):
        await self.until('should have the keyboard', lambda n: (n['focus'], 'it has not'), timeout)

    async def to_be_disabled(self, timeout=None):
        await self.until('should be disabled', lambda n: (not n['enabled'], 'it is not'), timeout)

    async def to_be_empty(self, timeout=None):
        await self.until('should be empty', lambda n: (not n['text'], n['text']), timeout)

    async def to_have_count(self, count, timeout=None):
        await self.until(f'should be there {count} times', lambda all_: (len(all_) == count, len(all_)), timeout, none=True)

    async def to_contain_text(self, text, use_inner_text=False, timeout=None):
        k = 'shown' if use_inner_text else 'text'
        await self.until(f'should say "{text}"', lambda n: (self.match(flat(n[k]), text, False), flat(n[k])), timeout)

    async def not_to_contain_text(self, text, use_inner_text=False, timeout=None):
        k = 'shown' if use_inner_text else 'text'
        await self.until(f'should not say "{text}"', lambda n: (not self.match(flat(n[k]), text, False), flat(n[k])), timeout)

    async def to_have_text(self, text, timeout=None):
        await self.until(f'should be "{text}"', lambda n: (self.match(flat(n['text']), text, True), flat(n['text'])), timeout)

    async def to_have_value(self, value, timeout=None):
        await self.until(f'should hold "{value}"', lambda n: (bool(value.search(n['value'])) if isinstance(value, re.Pattern) else n['value'] == value, n['value']), timeout)

    async def to_have_attribute(self, name, value, timeout=None):
        await self.until(f'should have {name}={value}', lambda n: (n['attrs'].get(name) is not None and (bool(value.search(n['attrs'][name])) if isinstance(value, re.Pattern) else n['attrs'][name] == value), n['attrs'].get(name)), timeout)

    async def not_to_have_attribute(self, name, value, timeout=None):
        await self.until(f'should not have {name}={value}', lambda n: (n['attrs'].get(name) != value, n['attrs'].get(name)), timeout)


def expect(what):
    return Expect(what)


expect.set_options = lambda timeout: patience.__setitem__('expect', timeout / 1000)
