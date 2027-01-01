# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Compares the trees the views build (tree.exe) with what the old page showed for the
# same answers and own state (test/window/ref/record.py).
#   python -I compare.py tree.exe folder [part of a name]
import collections, difflib, glob, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, 'work')
PART = 40  # states for one process

# What differs on purpose; everything else is a failure.
ADDED = {'ask2', 'palRun'}  # data-act of the two controls the page listened to by element


def kids(n):
    return n.get('c', [])


def find(n, test):
    if isinstance(n, dict) and 't' in n:
        if test(n):
            return n
        for c in kids(n):
            got = find(c, test)
            if got:
                return got
    return None


def words(n):
    if isinstance(n, str):
        return n
    if 'w' in n:
        return n['w']
    return ''.join(words(c) for c in kids(n))


def by_id(tree, i):
    return find(tree, lambda n: n['a'].get('id') == i)


# The own state of a recording. The page kept the layer and the toast as elements only,
# so their names are read off the tree.
def own_of(rec):
    own, read = dict(rec['own']), {}
    tree = rec['tree']
    own['now'] = str(int(rec['now'] / 1000))
    own['locale'] = 'en-US'
    layer = by_id(tree, 'layer')
    if layer and find(layer, lambda n: 'pal' in n['a'].get('class', '').split()):
        read['pal'] = '1'
        read['pal.q'] = find(layer, lambda n: n['t'] == 'input').get('v', '')
        lines = find(layer, lambda n: n['t'] == 'ul')['c']
        read['pal.at'] = str(next((i for i, li in enumerate(lines) if li['a'].get('aria-selected') == 'true'), 0))
    if layer and find(layer, lambda n: 'ask2' in n['a'].get('class', '').split()):
        title = words(find(layer, lambda n: n['t'] == 'h2'))
        m = re.match(r'The servers in (.*) belong to volunteers$', title)
        read['ask2'] = re.sub(r'^the ', '', m.group(1)) if m else ''
        if title == 'These free servers belong to Riseup':
            read['ask2.who'] = 'riseup'
        if find(layer, lambda n: n['t'] == 'button' and words(n) in ('Use them', 'Use Riseup')):
            read['ask2.ask'] = '1'
    toast = by_id(tree, 'toast')
    if toast and toast.get('c'):
        box = toast['c'][0]
        read['toast.text'] = words(box['c'][0])
        if 'bad' in box['a'].get('class', '').split():
            read['toast.bad'] = '1'
        for b in box['c'][1:]:
            if b['a']['data-act'] == 'toastUndo':
                read['toast.undo'] = '1'
            if b['a']['data-act'] == 'offer':
                read['toast.offer'] = words(b)
                read['toast.do'] = b['a']['data-arg']
    said = by_id(tree, 'announce')
    if said and words(said):
        read['announce'] = words(said)
    # A state made by mutate.mjs brings these itself.
    return {**read, **own}


def case_of(rec):
    lines = [f"A\t{k}\t{json.dumps(v, separators=(',', ':'))}" for k, v in rec['answers'].items()]
    lines += [f"U\t{k}\t{json.dumps(v)}" for k, v in own_of(rec).items()]
    # knet's window keeps whole bytes a second. The floor shows the same from 1000 on.
    lines += [f"R\t{k}\t{int(v) if v >= 1000 else int(v + 0.5)}" for k, v in rec.get('rates', {}).items()]
    return '\n'.join(lines) + '\n'


def style_of(text):
    out = {}
    for part in text.split(';'):
        if ':' in part:
            k, v = part.split(':', 1)
            out[k.strip()] = v.strip()
    return out


def same_style(a, b):
    if a.keys() != b.keys():
        return False
    for k in a:
        x, y = re.match(r'(-?[\d.]+)px$', a[k]), re.match(r'(-?[\d.]+)px$', b[k])
        if not (x and y and abs(float(x[1]) - float(y[1])) < 0.01 or a[k] == b[k]):
            return False
    return True


# One shape for both trees: ('text', words) or (tag, attributes, kids, live value).
def shape(n, ours, where=''):
    if isinstance(n, str):
        return ('text', n)
    if 'w' in n:
        return ('text', n['w'])
    a = dict(n.get('a', {}))
    cls = set(a.pop('class', '').split())
    style = style_of(a.pop('style', ''))
    if not ours:
        if 'data-v' in a:
            a['value'] = a.pop('data-v')
        # dom.js marks characters that are new on the screen; no view does.
        if 'data-roll' in a or 'roll' in cls:
            cls.discard('roll')
            style.pop('animation-delay', None)
    elif a.get('data-act') in ADDED:
        del a['data-act'], a['data-arg']
    if cls:
        a['class'] = ' '.join(sorted(cls))
    if style:
        a['style'] = style
    out = []
    frame = n['t'] == 'body' or a.get('id') == 'app'
    for c in kids(n):
        k = shape(c, ours)
        # The page file's own line breaks, and words that are empty, are nothing.
        if k[0] == 'text' and (k[1] == '' or (frame and not k[1].strip())):
            continue
        out.append(k)
    return (n['t'], a, out, n.get('v'))


def label(n):
    if n[0] == 'text':
        return 'words'
    cls = n[1].get('class', '')
    return n[0] + ('.' + cls.replace(' ', '.') if cls else '')


def sig(n):
    return ('text', n[1]) if n[0] == 'text' else (n[0], n[1].get('data-k'), n[1].get('class'), n[1].get('id'))


def compare(want, got, path, out):
    where = ' > '.join(path[-3:])
    if want[0] == 'text' or got[0] == 'text':
        if want[0] != got[0]:
            out.append((f'{where}: {label(want)} became {label(got)}', f'{want[1]!r} / {got[1]!r}'))
        elif want[1] != got[1]:
            out.append((f'{where}: words', f'page {want[1]!r}, window {got[1]!r}'))
        return
    if want[0] != got[0]:
        out.append((f'{where}: tag', f'page {label(want)}, window {label(got)}'))
        return
    wa, ga = dict(want[1]), dict(got[1])
    if want[3] is not None:
        live = wa.pop('value', want[3])
        mine = ga.pop('value', '')
        if live != mine:
            out.append((f'{where} > {label(want)}: field value', f'page {live!r}, window {mine!r}'))
    for k in sorted(set(wa) | set(ga)):
        x, y = wa.get(k), ga.get(k)
        if k == 'style' and x is not None and y is not None and same_style(x, y):
            continue
        if x != y:
            out.append((f'{where} > {label(want)}: attribute {k}', f'page {x!r}, window {y!r}'))
    a, b = want[2], got[2]
    here = path + [label(want)]
    if len(a) == len(b) and all(x[0] == y[0] for x, y in zip(a, b)):
        for x, y in zip(a, b):
            compare(x, y, here, out)
        return
    m = difflib.SequenceMatcher(a=[repr(sig(x)) for x in a], b=[repr(sig(y)) for y in b], autojunk=False)
    for tag, i, j, k, l in m.get_opcodes():
        if tag == 'equal' or (tag == 'replace' and j - i == l - k):
            for x, y in zip(a[i:j], b[k:l]):
                compare(x, y, here, out)
        else:
            out.append((f'{" > ".join(here[-3:])}: kids', 'page ' + str([label(x) if x[0] != 'text' else x[1] for x in a[i:j]])[:200]
                        + ', window ' + str([label(y) if y[0] != 'text' else y[1] for y in b[k:l]])[:200]))


def main():
    exe, folder, only = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ''
    os.makedirs(WORK, exist_ok=True)
    start = time.time()
    files = [f for f in sorted(glob.glob(os.path.join(folder, '*.json'))) if only in os.path.basename(f)]
    groups = collections.defaultdict(list)
    bad, done, skipped = set(), 0, []
    for at in range(0, len(files), PART):
        recs, names = [], []
        for i, f in enumerate(files[at:at + PART]):
            try:
                with open(f, encoding='utf-8') as h:
                    rec = json.load(h)
            except ValueError:
                skipped.append(os.path.basename(f))  # the recorder is writing it
                continue
            case = os.path.join(WORK, f'{i}.case')
            with open(case, 'w', encoding='utf-8', errors='surrogatepass', newline='\n') as h:
                h.write(case_of(rec))
            recs.append((os.path.basename(f), rec))
            names.append(case.replace('\\', '/'))
        with open(os.path.join(WORK, 'list'), 'w', newline='\n') as h:
            h.write('\n'.join(names) + '\n')
        run = subprocess.run([exe, os.path.join(WORK, 'list')], capture_output=True, timeout=600)
        lines = run.stdout.decode('utf-8', 'replace').split('\n')
        trees = [x for x in lines if x.startswith('{')]
        for x in lines:
            if x and not x.startswith('{'):
                print(x[:300])
        if len(trees) != len(recs):
            print(f'tree.exe gave {len(trees)} trees for {len(recs)} states (exit {run.returncode}) at {recs[len(trees)][0]}: {run.stderr[-500:]}')
            sys.exit(1)
        for (name, rec), line in zip(recs, trees):
            diffs = []
            compare(shape(rec['tree'], False), shape(json.loads(line), True), [], diffs)
            done += 1
            for what, example in diffs:
                bad.add(name)
                groups[what].append((name, example))
    for what, found in sorted(groups.items(), key=lambda x: -len(x[1]))[:int(os.environ.get('SHOW', '40'))]:
        print(f'{len(found):6}  in {len({n for n, _ in found}):4} states  {what}\n        {found[0][0]}: {found[0][1][:400]}')
    if skipped:
        print(f'{len(skipped)} files could not be read (still being written): {skipped[:3]}')
    print(f'{done} states, {done - len(bad)} the same, {len(bad)} differ in {len(groups)} ways, {time.time() - start:.0f} s')
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
