# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Runs box.exe over recorded states and compares what it gives with what Edge had.
#   check.py box.exe [folder with *.json] [--only part] [--max n] [--show n] [--all]
import collections, glob, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))


def arg(name, other):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else other


EXE = os.path.abspath(sys.argv[1])
FOLDER = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith('--') else os.path.join(HERE, '..', 'ref', 'out')
ONLY, MOST, SHOW = arg('--only', ''), int(arg('--max', '0')), int(arg('--show', '30'))
ALL = '--all' in sys.argv        # every box beyond 1 px, one line each
SEE = open(os.path.join(HERE, '..', 'ref', 'see.js'), encoding='utf-8').read()
F = ''.join(re.findall(r"'([^']*)'", SEE[SEE.index('const F'):SEE.index("split(' ')")])).split(' ')

# The numbers of a style, in the order of look.kry.
NAMES = re.findall(r'^let (S_\w+) = (\d+)', open(os.path.join(HERE, '..', '..', '..', 'src', 'look.kry'), encoding='utf-8').read(), re.M)
AT = {n: int(v) // 8 for n, v in NAMES if n not in ('S_INHERITED', 'S_SIZE_ALL')}

L_EXPR, L_AUTO, L_NONE, L_NORMAL, L_MAX = 10**15, 2 * 10**15, 2 * 10**15 + 1, 2 * 10**15 + 2, 2 * 10**15 + 3
DISPLAY = ['none', 'block', 'inline', 'inline-block', 'flex', 'inline-flex', 'grid', 'table', 'table-row', 'table-cell', 'list-item', 'table-caption']
ALIGN = ['normal', 'stretch', 'start', 'center', 'end', 'baseline', 'space-between', 'flex-start', 'flex-end']


def num(x):
    return float(x.rstrip('px'))


def near(px, u, slack=1 / 64 + 1e-6):
    return abs(px - u / 64) <= slack


def colour(text):
    if text == 'none':
        return 0
    m = [float(x) for x in re.findall(r'[\d.]+', text)]
    a = m[3] if len(m) > 3 else 1
    return (int(m[0]) << 24) | (int(m[1]) << 16) | (int(m[2]) << 8) | round(a * 255)


def same_colour(text, v):
    want = colour(text)
    if (want & 255) == 0 and (v & 255) == 0:
        return True
    return want >> 8 == v >> 8 and abs((want & 255) - (v & 255)) <= 1


# field -> (is it equal, what we say instead). g(name) is the number of the style.
def check(field, want, g):
    def S(n):
        return g('S_' + n)

    def word(v):
        return want == v, v

    def length(v, auto='auto'):
        if v >= L_AUTO:
            t = {L_AUTO: 'auto', L_NONE: 'none', L_NORMAL: 'normal', L_MAX: 'max-content'}[v]
            return want == t, t
        if v >= L_EXPR:
            return True, 'expr'
        if not want.endswith('px'):
            return False, f'{v / 64}px'
        return near(num(want), v), f'{v / 64}px'

    sides = {'top': 0, 'right': 1, 'bottom': 2, 'left': 3}
    if field == 'display':
        return word(DISPLAY[S('DISPLAY')])
    if field == 'position':
        return word(['static', 'relative', 'absolute', 'fixed', 'sticky'][S('POSITION')])
    if field in sides:
        v = S(field.upper())
        if S('POSITION') in (2, 3) or (S('POSITION') == 1 and v >= L_EXPR):
            return True, 'used'
        return length(v)
    if field == 'z-index':
        v = S('Z')
        return word('auto' if v == L_AUTO else str(v))
    m = re.match(r'(margin|padding)-(\w+)', field)
    if m:
        v = S(('M' if m[1] == 'margin' else 'P') + m[2][0].upper())
        if v == L_AUTO:
            return True, 'used'
        return length(v)
    m = re.match(r'border-(top|right|bottom|left)-(width|style|color)', field)
    if m:
        k = sides[m[1]]
        if m[2] == 'width':
            return length(g('S_B' + 'TRBL'[k]))
        if m[2] == 'style':
            return word(['none', 'solid', 'dashed'][g('S_BT_STYLE', k)])
        return same_colour(want, g('S_BT_COLOR', k)), hex(g('S_BT_COLOR', k))
    m = re.match(r'border-(top|bottom)-(left|right)-radius', field)
    if m:
        return length(S('R' + str({'top-left': 1, 'top-right': 2, 'bottom-right': 3, 'bottom-left': 4}[m[1] + '-' + m[2]])))
    if field == 'background-color':
        return same_colour(want, S('BACK')), hex(S('BACK'))
    if field == 'background-image':
        v = S('IMAGE')
        return (want == 'none') == (v == 0), str(v)
    if field == 'box-shadow':
        v = S('SHADOW')
        if not v:
            return word('none')
        parts = re.findall(r'(rgba?\([^)]*\)) (\S+)px (\S+)px (\S+)px (\S+)px( inset)?', want)
        ok = len(parts) * 5 == len(v) and all(
            v[i * 5] == (1 if p[5] else 0) and near(float(p[1]), v[i * 5 + 1]) and near(float(p[2]), v[i * 5 + 2]) and near(float(p[4]), v[i * 5 + 3]) and same_colour(p[0], v[i * 5 + 4])
            for i, p in enumerate(parts))
        return ok, str(v)
    if field in ('color', 'outline-color'):
        v = S('COLOR' if field == 'color' else 'OUT_COLOR')
        return same_colour(want, v), hex(v)
    if field == 'opacity':
        return abs(float(want) - S('OPACITY') / 1000) < .002, S('OPACITY') / 1000
    if field == 'visibility':
        return word('visible' if S('VISIBLE') else 'hidden')
    if field in ('overflow-x', 'overflow-y'):
        return word(['visible', 'hidden', 'auto', 'clip'][S('OVER_X' if field[-1] == 'x' else 'OVER_Y')])
    if field == 'font-size':
        return abs(num(want) - S('EM') / 1e6) < .001, f"{S('EM') / 1e6}px"
    if field == 'font-weight':
        return word(str(S('WEIGHT')))
    if field == 'line-height':
        return length(S('LINE'))
    if field == 'letter-spacing':
        v = S('SPACING')
        if want == 'normal':
            return v == 0, v
        return near(num(want), v), v / 64
    if field == 'font-variant-numeric':
        return word('tabular-nums' if S('TABULAR') else 'normal')
    if field == 'text-align':
        w = {'start': 'left', '-webkit-center': 'center'}.get(want, want)
        v = ['left', 'center', 'right'][S('ALIGN')]
        return w == v, v
    if field == 'white-space-collapse':
        return True, ''
    if field == 'text-wrap-mode':
        return word('nowrap' if S('WHITE') else 'wrap')
    if field == 'text-wrap-style':
        return word(['auto', 'balance', 'pretty'][S('WRAP')])
    if field == 'overflow-wrap':
        return word('anywhere' if S('ANYWHERE') else 'normal')
    if field == 'text-overflow':
        return word('ellipsis' if S('ELLIPSIS') else 'clip')
    if field == 'text-decoration-line':
        return word('underline' if S('UNDERLINE') else 'none')
    if field == 'vertical-align':
        if S('VSHIFT'):
            return near(num(want), S('VSHIFT'), 2 / 64), S('VSHIFT') / 64
        return word(['baseline', 'middle', 'top'][S('VALIGN')])
    if field == 'flex-direction':
        return word('column' if S('FLEX_DIR') else 'row')
    if field == 'flex-wrap':
        return word('wrap' if S('FLEX_WRAP') else 'nowrap')
    if field in ('flex-grow', 'flex-shrink'):
        return abs(float(want) - S(field[5:].upper()) / 1000) < .002, S(field[5:].upper()) / 1000
    if field == 'flex-basis':
        v = S('BASIS')
        if v >= L_EXPR and v < L_AUTO:
            return want == '0%', '0%'
        return length(v)
    if field in ('align-items', 'align-self', 'align-content', 'justify-content', 'justify-items'):
        v = S({'align-items': 'ALIGN_ITEMS', 'align-self': 'ALIGN_SELF', 'align-content': 'ALIGN_CONTENT', 'justify-content': 'JUSTIFY', 'justify-items': 'JUSTIFY_ITEMS'}[field])
        t = ALIGN[v]
        if field == 'align-self' and v == 0:
            t = 'auto'
        # Edge writes flex-start and flex-end its own way
        w = want.replace('flow-', 'flex-')
        return w == t, t
    if field in ('row-gap', 'column-gap'):
        return length(S('GAP_Y' if field[0] == 'r' else 'GAP_X'))
    if field == 'column-width':
        return length(S('COLUMN_W'))
    if field == 'transform':
        x, y, sx = S('MOVE_X'), S('MOVE_Y'), S('SCALE_X')
        if not x and not y and sx == 1000:
            return word('none')
        m = re.match(r'matrix\(([^)]*)\)', want)
        if not m:
            return False, f'{x} {y} {sx}'
        v = [float(t) for t in m[1].split(',')]
        ok = abs(v[0] - sx / 1000) < .002 and (x >= L_EXPR or near(v[4], x)) and (y >= L_EXPR or near(v[5], y))
        return ok, f'{x} {y} {sx}'
    if field == 'cursor':
        return word(['auto', 'default', 'pointer', 'text'][S('CURSOR')])
    if field == 'pointer-events':
        return word('auto' if S('POINTER') else 'none')
    if field == 'user-select':
        return word(['auto', 'none', 'all'][S('SELECT')])
    if field == 'outline-style':
        return word(['none', 'solid'][S('OUT_STYLE')])
    if field == 'outline-width':
        return length(S('OUT_W'))
    if field == 'outline-offset':
        return length(S('OUT_OFF'))
    if field in ('fill', 'stroke'):
        v = S(field.upper())
        if want == 'none':
            return v == 0, hex(v)
        return same_colour(want, v), hex(v)
    if field == 'stroke-width':
        return length(S('STROKE_W'))
    return False, '?'


def describe(n):
    a = n.get('a', {})
    return n.get('t', '') + ('#' + a['id'] if 'id' in a else '') + ''.join('.' + c for c in a.get('class', '').split())


bad = collections.defaultdict(lambda: [0, []])
counts = collections.Counter()


def styles(name, rec, mine):
    seen = {}

    def one(node, where, ri, mi, part=''):
        if mi < 0:
            bad['missing' + part][0] += 1
            bad['missing' + part][1].append((name, where))
            return
        counts['styles'] += 1
        key = (ri, mi)
        res = seen.get(key)
        if res is None:
            st = mine['st'][mi]
            g = lambda n, k=0: st[AT[n] + k]
            res = []
            for f, want in zip(F, rec['styles'][ri]):
                ok, got = check(f, want, g)
                if not ok:
                    res.append((f, want, str(got)))
            seen[key] = res
        for f, want, got in res:
            e = bad[(f, part, want, got)]
            e[0] += 1
            if len(e[1]) < 1:
                e[1].append((name, where))

    els = iter(mine['el'])

    def walk(node, path):
        where = path + ' ' + describe(node)
        got = next(els, None)
        if got is None:
            bad['fewer elements'][0] += 1
            return
        one(node, where, node['s'], got[0])
        for k, part in enumerate(['before', 'after']):
            if part in node:
                one(node, where, node[part], got[1 + k], '::' + part)
            elif got[1 + k] >= 0:
                bad['extra ::' + part][0] += 1
                bad['extra ::' + part][1].append((name, where))
        if node['t'] != 'svg':
            for c in node.get('c', []):
                if isinstance(c, dict) and 't' in c:
                    walk(c, where)

    walk(rec['tree'], '')


# --- boxes -------------------------------------------------------------------------
BOXES = collections.Counter()          # how far off: every box and line of text
WORST = {}                             # kind -> [count, worst, example], by what differs from the parent


def note(kind, off, own, example):
    BOXES['all'] += 1
    if off > 1.0001 and ALL:
        print('BEYOND', kind, round(off, 2), example[0], example[2:])
    BOXES['exact' if off <= .1 else 'near' if off <= 1.0001 else 'off'] += 1
    if own > .1:
        e = WORST.setdefault(kind, [0, 0, None, 0])
        e[0] += 1
        if own > 1.0001:
            e[3] += 1
        if own > e[1]:
            e[1], e[2] = own, example


def boxes(name, rec, mine):
    els = iter(mine['el'])
    styles = mine['st']

    def length(v, basis):
        return v / 64 if v < L_EXPR else 0

    found = []          # (node, path, where, element's numbers, origin, moves) in order
    lines = {}          # words node -> its pieces, in the window

    def place(node, path, origin, moves):
        got = next(els, None)
        if got is None:
            return
        st = styles[got[0]]
        x, y, w, h = [v / 64 for v in got[3:7]]
        skip = got[13]
        shown = st[AT['S_DISPLAY']] != 0 and not (skip and not st[AT['S_CLIPPED']])
        if shown:
            ax, ay = origin[0] + x, origin[1] + y
        else:
            ax = ay = 0
            w = h = 0
        mx, my, sx = st[AT['S_MOVE_X']], st[AT['S_MOVE_Y']], st[AT['S_SCALE_X']] / 1000
        if mx or my or sx != 1:
            moves = moves + [(mx / 64 if mx < L_EXPR else -w / 2, my / 64 if my < L_EXPR else 0, sx, ax + w / 2)]
        sc = node.get('sc')
        scroll = sc[:2] if sc else (0, 0)
        inner = (ax - scroll[0], ay - scroll[1])
        for p in got[14]:
            px, py, pw, ph = inner[0] + p[1] / 64, inner[1] + p[2] / 64, p[3] / 64, p[4] / 64
            for dx, dy, scale, centre in reversed(moves):
                px, pw, py = centre + (px - centre) * scale + dx, pw * scale, py + dy
            lines.setdefault(p[5], []).append([px, py, pw, ph])
        r = node['x']
        found.append((node, path, got, (ax, ay, w, h), origin, moves, shown, (r[0] - scroll[0], r[1] - scroll[1])))
        if node['t'] != 'svg':
            for c in node.get('c', []):
                if isinstance(c, dict) and 't' in c:
                    place(c, path + ' ' + describe(c), inner + (r[0] - scroll[0], r[1] - scroll[1]), moves)

    place(rec['tree'], describe(rec['tree']), (0, 0, 0, 0), [])
    for node, path, got, (ax, ay, w, h), origin, moves, shown, inner in found:
        where = describe(node)
        bx, by, bw = ax, ay, w
        for dx, dy, scale, centre in reversed(moves):
            bx, bw = centre + (bx - centre) * scale + dx, bw * scale
            by += dy
        r = node['x']
        off = max(abs(bx - r[0]), abs(by - r[1]), abs(bw - r[2]), abs(h - r[3]))
        # what is off already in the parent is not this box's fault
        own = max(abs((bx - origin[0]) - (r[0] - origin[2])), abs((by - origin[1]) - (r[1] - origin[3])), abs(bw - r[2]), abs(h - r[3])) if shown and len(origin) > 2 and not moves else off
        note(where, off, own, (name, path, 'edge', r, 'knet', [bx, by, bw, h]))
        sc = node.get('sc')
        if sc and shown and node['t'] not in ('input', 'svg', 'select', 'progress'):
            have = [got[11] / 64, got[12] / 64, got[9] / 64, got[10] / 64]
            d = max(abs(a - b) for a, b in zip(sc[2:], have))
            if d > 1.0001:
                note(where + ' scroll', d, d, (name, path, 'edge', sc[2:], 'knet', have))
        if node['t'] == 'svg':
            continue
        ids = iter(got[15])
        for c in node.get('c', []):
            if isinstance(c, str) or 't' in c or not c['w']:
                continue
            at = next(ids, None)
            if not c['w'].strip() or not shown:
                continue
            have = lines.get(at, [])
            want = c['r']
            # a cut line is recorded twice: whole, and as far as it shows
            if len(want) == 2 and len(have) == 1 and want[0][:2] == want[1][:2]:
                want = want[1:]
            if len(want) != len(have):
                note(where + ' text lines', 99, 99, (name, path, c['w'][:40], 'edge', want[:3], 'knet', have[:3]))
                continue
            for a, b in zip(want, have):
                d = max(abs(i - j) for i, j in zip(a, b))
                rel = max(abs((a[0] - inner[0]) - (b[0] - ax)), abs((a[1] - inner[1]) - (b[1] - ay)), abs(a[2] - b[2]), abs(a[3] - b[3])) if not moves else d
                note(where + ' text', d, rel, (name, path, c['w'][:40], 'edge', a, 'knet', b))



def main():
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    files = sorted(glob.glob(os.path.join(FOLDER, '*.json')))
    files = [f for f in files if ONLY in os.path.basename(f)]
    if MOST:
        files = files[::max(1, len(files) // MOST)][:MOST]
    listing = os.path.join(HERE, 'out', 'list.txt')
    result = os.path.join(HERE, 'out', 'result.txt')
    open(listing, 'w', newline='\n').write('\n'.join(f.replace('\\', '/') for f in files))
    start = time.time()
    with open(result, 'wb') as out:
        code = subprocess.run([EXE, listing], stdout=out, cwd=HERE).returncode
    print(f'{len(files)} states, box.exe {time.time() - start:.0f} s, exit {code}')
    done = 0
    for line in open(result, encoding='utf-8', errors='replace'):
        if not line.startswith('{'):
            print(line.rstrip())
            continue
        mine = json.loads(line)
        rec = json.load(open(mine['file'], encoding='utf-8'))
        done += 1
        styles(os.path.basename(mine['file'])[:-5], rec, mine)
        boxes(os.path.basename(mine['file'])[:-5], rec, mine)
    print(f"{done} states compared, {counts['styles']} styles")
    if not done:
        sys.exit('nothing compared')
    print(f"boxes and lines of text: {BOXES['all']}, within 0.1 px {BOXES['exact']}, within 1 px {BOXES['near']} more, beyond {BOXES['off']}")
    for k, (n, worst, ex, far) in sorted(WORST.items(), key=lambda kv: (-kv[1][3], -kv[1][0]))[:SHOW]:
        print(f'  {k}: {n} ({far} beyond 1 px), worst {worst:.3f}: {ex}')
    if not bad:
        print('all styles equal')
        return
    wrong = sorted(bad.items(), key=lambda kv: -kv[1][0])
    print(f'{len(wrong)} kinds of difference, {sum(v[0] for _, v in wrong)} in all')
    for k, (n, ex) in wrong[:60]:
        print(n, k, ex[:1])


main()
