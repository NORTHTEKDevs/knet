# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# view.py <name> <left> <top> <right> <bottom> [zoom]: Edge's, knet's and the difference, below each other
import sys
from PIL import Image
n, box, z = sys.argv[1], tuple(int(v) for v in sys.argv[2:6]), float(sys.argv[6]) if len(sys.argv) > 6 else 1
im = Image.open(f'out/{n}.png'); W, H = im.size; h = H // 3
parts = [im.crop((0, i * h, W, (i + 1) * h)).crop(box) for i in range(3)]
w, hh = (int(v * z) for v in parts[0].size)
o = Image.new('RGB', (w, hh * 3 + 8), (90, 90, 90))
for i, p in enumerate(parts):
    o.paste(p.resize((w, hh), Image.NEAREST if z > 1 else Image.LANCZOS), (0, i * (hh + 4)))
o.save('out/view.png'); print(o.size)
