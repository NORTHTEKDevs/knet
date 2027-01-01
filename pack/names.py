# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Fails when something that was built still says where it was built: the path of this
Windows account's folder (C:\\Users\\<name>) or of the repository. The build keeps both out
(see setup.sh); this is the check that it did.

    python -I pack/names.py <file or folder> ...
"""
import ctypes
import os
import pathlib
import re
import sys


def short(path):
    """The 8.3 name of a path, which some build tools use."""
    buf = ctypes.create_unicode_buffer(32768)
    return buf.value if ctypes.windll.kernel32.GetShortPathNameW(path, buf, len(buf)) else path


def patterns():
    """As one and as two bytes a letter, with either slash, one or two of it."""
    profile = os.environ['USERPROFILE']
    name = re.split(r'[\\/]+', profile.rstrip('\\/'))[-1]
    root = pathlib.Path(__file__).resolve().parents[1]
    paths = [['Users', name]]
    for folder in profile, str(root), short(profile), short(str(root)):
        paths.append(re.split(r'[\\/]+', folder.rstrip('\\/'))[1:] or [folder])    # without the drive letter
    for parts in paths:
        for code in ('utf-8', 'utf-16-le'):
            b = lambda s: re.escape(s.encode(code))
            slash = b'(?:' + b('\\') + b'|' + b('/') + b'){1,2}'
            yield re.compile(slash.join(b(p) for p in parts), re.I)


def main(places):
    if not places:
        sys.exit('usage: python -I pack/names.py <file or folder> ...')
    looked, found = [], list(patterns())
    for place in map(pathlib.Path, places):
        files = sorted(p for p in place.rglob('*') if p.is_file()) if place.is_dir() else [place]
        looked += files
    left = []
    for path in looked:
        data = path.read_bytes()
        for pattern in found:
            hit = pattern.search(data)
            if hit:
                around = data[max(0, hit.start() - 40):hit.end() + 80].replace(b'\0', b'')
                left.append('%s\n    ...%s...' % (path, around.decode('utf-8', 'replace').encode('ascii', 'replace').decode()))
                break
    if left:
        sys.exit('A path of this PC is in what was built:\n  ' + '\n  '.join(left))


if __name__ == '__main__':
    main(sys.argv[1:])
