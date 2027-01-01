# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# A large page for "tree.exe bench": 300 connections, 40 countries, 40 rules.
#   python -I big.py <a recorded state with free servers> <page>
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I leaves it out
from compare import case_of

rec = json.load(open(sys.argv[1], encoding='utf-8'))
a = rec['answers']
one = a['conns']['open'][0]
a['conns']['open'] = [dict(one, id=1000 + i, program=f'program{i % 30}.exe', host=f'host{i}.example.com', down=i * 5000, up=i * 70) for i in range(300)]
lands = a['free']['countries']
codes = 'AT AU BE BG BR CA CH CL CO CZ DE DK EE ES FI FR GB GR HK HR HU ID IE IL IN IS IT JP KR LT LU LV MX MY NL NO NZ PL PT RO'.split()
a['free']['countries'] = [dict(lands[0], code=c, name='', by='volunteer' if i % 2 else 'riseup') for i, c in enumerate(codes)]
a['rules']['sites'] = [{'id': 100 + i, 'match': f'host{i}.example.com', 'action': 'direct', 'hits': i} for i in range(40)]
rec['own']['page'] = sys.argv[2]
rec['rates'] = {str(1000 + i): i * 100 for i in range(300)}
sys.stdout.write(case_of(rec))
