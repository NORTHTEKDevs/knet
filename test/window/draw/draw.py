# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Compares pictures: what Edge painted (recorded with --pictures) and what knet paints.
#   python draw.py <folder> [part of a name ...] [--keep]
# Text is smoothed a little differently, so what counts is the difference of small areas, and of
# every word how much ink it has. A word or an area that only one of them shows is a fault: exit 1.
# out/<name>.png: both and the difference, for those with a fault (all with --keep).
import glob, json, os, subprocess, sys
from concurrent.futures import ProcessPoolExecutor
import numpy as np
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out')
T = 12                      # pixels, the side of a small area
SOME = 8                    # pictures for one run of draw.exe
LESS, MORE, SEEN = .55, 1.6, 4  # ink of a word in knet, times that in Edge; and how much light that must be
FAR = 26                    # how far the light of a small area may be off, of 255


def words_of(n):
    """Every piece of text with its places on the page."""
    if not isinstance(n, dict):
        return
    if 'w' in n and n['w'].strip():
        yield n['w'].strip(), n['r']
    for c in n.get('c', []):
        yield from words_of(c)


def apart(n):
    """Places that differ on purpose: the ring that turns, the arrow of a list, what is selected in a field."""
    if not isinstance(n, dict) or 'x' not in n:
        return
    if n['t'] == 'select' or n['t'] == 'input' and n.get('foc'):
        yield n['x']
    for c in n.get('c', []):
        if isinstance(c, dict) and c.get('t') == 'svg' and 'ring' in (c.get('a') or {}).get('class', '').split():
            yield n['x']
        yield from apart(c)


def ink_of(picture, box):
    """How much of it stands out from what is behind it."""
    l, t, r, b = box
    part = picture[t:b, l:r].reshape(-1, 3)
    return np.abs(part - np.median(part, axis=0)).max(axis=1).sum() / 255


def range_of(light, more):
    """Lightest minus darkest in each small area, made larger (or smaller) by `more` pixels on every side."""
    h, w = light.shape
    padded = np.pad(light, max(more, 0), mode='edge')
    size, from_ = T + 2 * more, max(-more, 0)
    view = np.lib.stride_tricks.sliding_window_view(padded, (size, size))[from_::T, from_::T]
    return (view.max(axis=(2, 3)) - view.min(axis=(2, 3)))[:h // T, :w // T]


def compare(job):
    folder, some, keep = job
    lines, dpis, trees = [], {}, {}
    for n in some:
        with open(os.path.join(folder, n + '.json'), encoding='utf-8') as f:
            state = json.load(f)
        trees[n] = state['tree']
        dpis[n] = round(Image.open(os.path.join(folder, n + '.png')).width / state['w'] * 96)
        lines.append(f"{os.path.join(folder, n + '.json')}|{dpis[n]}|{os.path.join(OUT, n + '.bmp')}")
    list_file = os.path.join(OUT, some[0] + '.txt')
    with open(list_file, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines))
    said = subprocess.run([os.environ.get('KNET_DRAW') or os.path.join(OUT, 'draw.exe'), list_file], cwd=HERE, capture_output=True, text=True, encoding='utf-8')
    os.remove(list_file)
    if said.returncode or len(said.stdout.split('\n')) < len(some):
        return [], [f'draw.exe ended with {said.returncode} for {some[0]} and the next: {said.stdout[-300:]} {said.stderr[-600:]}'], []
    rows, faults, inks = [], [], []
    for n in some:
        a = np.asarray(Image.open(os.path.join(folder, n + '.png')).convert('RGB')).astype(np.int16)
        b = np.asarray(Image.open(os.path.join(OUT, n + '.bmp')).convert('RGB')).astype(np.int16)
        os.remove(os.path.join(OUT, n + '.bmp'))
        s, bad = dpis[n] / 96, []
        h, w = min(a.shape[0], b.shape[0]) // T * T, min(a.shape[1], b.shape[1]) // T * T
        # The light of each small area, so that a letter smoothed otherwise counts for little. Edge
        # lays out in the screen's pixels, knet in the page's: a line may be one pixel higher or lower.
        light = lambda x: x[:h, :w].reshape(h // T, T, w // T, T, 3).mean(axis=(1, 3))
        lb = light(b)
        off = np.min([np.abs(light(np.roll(a, (down, right), axis=(0, 1))) - lb).max(axis=2) for down in (0, -1, 1) for right in (0, -1, 1)], axis=0)
        other_way = np.zeros(off.shape, bool)
        for x, y, wide, high in apart(trees[n]):
            other_way[max(0, int((y - 4) * s / T)):int((y + high + 4) * s / T) + 1, max(0, int((x - 4) * s / T)):int((x + wide + 4) * s / T) + 1] = True
        off[other_way] = 0
        rows.append((int((off > 9).sum()), float(off.max()), n))
        if off.max() > FAR:
            y, x = np.unravel_index(off.argmax(), off.shape)
            bad.append(f'the light is {off.max():.0f} off at ({round(x * T / s)}, {round(y * T / s)})')
        for word, places in words_of(trees[n]):
            for x, y, wide, high in places:
                box = max(0, round(x * s)), max(0, round(y * s)), min(a.shape[1], b.shape[1], round((x + wide) * s)), min(a.shape[0], b.shape[0], round((y + high) * s))
                if box[2] - box[0] < 3 or box[3] - box[1] < high * s * .7:      # cut off by the window's edge
                    continue
                ib = ink_of(b, box)
                # one pixel higher or lower is the same word
                ia = min((ink_of(a, (box[0], max(0, box[1] + d), box[2], box[3] + d)) for d in (0, -1, 1)), key=lambda i: abs(i - ib))
                if max(ia, ib) > 3:
                    inks.append((ib / max(ia, .01), ia, ib, n, word, tuple(round(v) for v in (x, y, wide, high))))
                    if not LESS < ib / max(ia, .01) < MORE and abs(ia - ib) * 255 > SEEN * (box[2] - box[0]) * (box[3] - box[1]):
                        bad.append(f'{word[:40]!r} at {inks[-1][5]} has {ib / max(ia, .01):.2f} times the ink')
        ga, gb = a[:h, :w].max(axis=2), b[:h, :w].max(axis=2)
        for what, one, other in (('only in Edge', ga, gb), ('only in knet', gb, ga)):
            ys, xs = np.nonzero((range_of(one, -2) > 60) & (range_of(other, 2) < 20) & ~other_way)
            if len(ys):
                bad.append(f'{what}: {len(ys)} areas, the first at ' + ' '.join(f'({round(x * T / s)}, {round(y * T / s)})' for y, x in list(zip(ys, xs))[:4]))
        faults += [f'{n}: {b}' for b in bad]
        if keep or bad:
            d = np.clip(np.abs(a[:h, :w] - b[:h, :w]) * 2, 0, 255)
            Image.fromarray(np.concatenate([a[:h, :w], b[:h, :w], d], axis=0).astype('uint8')).save(os.path.join(OUT, n + '.png'), compress_level=1)
    return rows, faults, inks


def main():
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    folder, parts, keep = os.path.abspath(args[0]), args[1:], '--keep' in sys.argv
    names = [os.path.basename(f)[:-4] for f in sorted(glob.glob(os.path.join(folder, '*.png')))]
    names = [n for n in names if not parts or any(p in n for p in parts)]
    if not names:
        print('no pictures in', folder)
        return 1
    rows, faults, inks = [], [], []
    with ProcessPoolExecutor(int(os.environ.get('KNET_WORKERS', '3'))) as pool:
        for r, f, i in pool.map(compare, [(folder, names[i:i + SOME], keep) for i in range(0, len(names), SOME)]):
            rows += r
            faults += f
            inks += i
    rows.sort(reverse=True)
    inks.sort()
    for count, most, n in rows[:12]:
        print(f'{count:5} areas differ, most {most:5.1f}   {n}')
    if '--ink' in sys.argv:
        for i in inks[:40] + inks[-40:]:
            print(f'    {i[0]:.2f} {i[1]:7.1f} {i[2]:7.1f}', i[3], repr(i[4][:40]), i[5])
    print(f'{len(rows)} pictures, {sum(1 for r in rows if r[0] == 0)} without a difference; {sum(r[0] for r in rows)} areas of {T} x {T} pixels differ, by {max([r[1] for r in rows] or [0]):.0f} at most')
    if inks:
        print(f'{len(inks)} words; knet has {inks[0][0]:.2f} to {inks[-1][0]:.2f} times the ink, the middle one {inks[len(inks) // 2][0]:.2f}')
    for f in faults[:60]:
        print('FAIL', f)
    print(f'{len(faults)} faults')
    return 1 if faults or len(rows) != len(names) else 0


if __name__ == '__main__':
    sys.exit(main())
