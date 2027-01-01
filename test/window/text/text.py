# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Text widths of src/gfx.kry against those Edge had in the recordings of test/window/ref.
#   python -I test/window/text/text.py [how many recordings]
import collections, glob, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = sorted(glob.glob(os.path.join(HERE, '..', 'ref', 'out', '*.json')))
FIELDS = open(os.path.join(HERE, '..', 'ref', 'see.js'), encoding='utf-8').read().split("const F = (")[1].split(").split")[0]
FIELDS = ' '.join(x.strip().strip("'").strip() for x in FIELDS.replace("' +", "'\n").split('\n')).split()
AT = {f: i for i, f in enumerate(FIELDS)}
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
take = int(sys.argv[1]) if len(sys.argv) > 1 else 200
FILES = FILES[::max(1, len(FILES) // take)]
seen = {}


def px(v):
    return 0 if v == 'normal' else float(v[:-2])


def letters(n):
    return n['w'] if 'w' in n else ''.join(letters(c) for c in n.get('c', []) if isinstance(c, dict))


# Left out: what the page stretches (transform), and a text whose neighbour follows without
# a space, because Edge moves the two letters that meet closer together.
def walk(n, styles, joined=False):
    if 's' not in n:
        return
    s = styles[n['s']]
    if s[AT['transform']] != 'none':
        return
    joined = joined and s[AT['display']] == 'inline'
    for i, c in enumerate(n['c']):
        after = ''.join(letters(x) for x in n['c'][i + 1:] if isinstance(x, dict))
        meets = after[:1].strip() != '' if after else joined
        if isinstance(c, dict) and 'w' in c and not meets:
            if len(c['r']) == 1 and c['w'].strip() == c['w'] and '  ' not in c['w'] and '\n' not in c['w'] and s[AT['display']] != 'none':
                key = (round(px(s[AT['font-size']]) * 64), int(s[AT['font-weight']]), round(px(s[AT['letter-spacing']]) * 64), int('tabular' in s[AT['font-variant-numeric']]), c['w'])
                seen.setdefault(key, c['r'][0][2])
        elif isinstance(c, dict):
            walk(c, styles, meets)


for f in FILES:
    d = json.load(open(f, encoding='utf-8'))
    walk(d['tree'], d['styles'])
keys = [k for k in seen if len(k[4].encode()) < 5000]
open(os.path.join(HERE, 'cases.txt'), 'w', encoding='utf-8', newline='\n').write('\n'.join('|'.join(map(str, k)) for k in keys) + '\n')
out = subprocess.run([os.path.join(HERE, 'text.exe')], cwd=HERE, capture_output=True, text=True, encoding='utf-8').stdout.splitlines()
off = collections.defaultdict(list)
for k, line in zip(keys, out):
    mine = int(line.split()[0]) / 64
    off[k[:4]].append((abs(mine - seen[k]), mine, seen[k], k[4]))
worst = 0
for font, rows in sorted(off.items()):
    rows.sort(reverse=True)
    worst = max(worst, rows[0][0])
    print(f'{font[0] / 64:6.2f} px  weight {font[1]}  spacing {font[2]:4}  figures {font[3]}  {len(rows):5} texts  largest difference {rows[0][0]:.3f} px  middle {rows[len(rows) // 2][0]:.3f}   {rows[0][3][:50]!r} {rows[0][1]:.2f} instead of {rows[0][2]:.2f}')
print(out[-1] if out else 'nothing came')
print(f'{len(keys)} texts, largest difference {worst:.3f} px')
sys.exit(0 if out and len(out) == len(keys) + 1 and worst < 0.5 else 1)
