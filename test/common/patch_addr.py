# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Writes a copy of src/addr.kry for tests on this PC, in which 127.77.0.0/16
to 127.80.0.0/16 play the internet: public, and not loopback. The real file stays as it is.

    python -I test/common/patch_addr.py <where to write addr.kry>

Windows lets any program listen on and connect from every 127.x.y.z without
setting anything up. With the prefix ::ffff:127.77.0.0 / 112 the generated
addresses are real source addresses too, and a test site can see them.
"""
import pathlib, sys

src = pathlib.Path(__file__).resolve().parents[2] / 'src' / 'addr.kry'
text = src.read_text(encoding='utf-8')
extra = '''
// TEST COPY: 127.77.0.0/16 to 127.80.0.0/16 play the internet.
@capabilities(ffi)
fn addr_test_net(A: i64) -> bool {
    return addr_is4(A) and get8(A + 12) == 127 and get8(A + 13) >= 77 and get8(A + 13) <= 80
}
'''
for name, answer in (('addr_public', 'true'), ('addr_loopback', 'false')):
    head = f'fn {name}(A: i64) -> bool {{\n'
    assert text.count(head) == 1, name
    text = text.replace(head, head + f'    if addr_test_net(A) {{ return {answer} }}\n')
pathlib.Path(sys.argv[1]).write_text(text + extra, encoding='utf-8', newline='')
