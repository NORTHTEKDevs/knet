# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The download: a folder as a zip file, and its SHA-256 beside it. The same files give the
same bytes: fixed order, fixed dates, fixed attributes.

    python -I pack/zip.py <folder> <file.zip>

The files lie in a folder named like the given one (dist/knet gives knet/...).
"""
import hashlib
import pathlib
import sys
import zipfile


def main(folder, out):
    folder, out = pathlib.Path(folder).resolve(), pathlib.Path(out).resolve()
    files = sorted((p.relative_to(folder).as_posix(), p) for p in folder.rglob('*') if p.is_file())
    if not files:
        sys.exit('There is nothing in %s.' % folder)
    part = out.with_name(out.name + '.part')
    with zipfile.ZipFile(part, 'w') as z:
        for name, path in files:
            info = zipfile.ZipInfo(folder.name + '/' + name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0
            info.external_attr = 0x20       # an ordinary file, for Windows
            z.writestr(info, path.read_bytes(), compresslevel=9)
    part.replace(out)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_name(out.name + '.sha256').write_bytes(('%s  %s\n' % (digest, out.name)).encode())


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: python -I pack/zip.py <folder> <file.zip>')
    main(*sys.argv[1:])
