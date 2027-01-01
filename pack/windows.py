# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Turns a linked knet.exe into a program without a console, with an icon, version information and a manifest,
that loads its DLLs from System32 only. Also writes knet.ico (the tray and the shortcuts use it).

    python -I pack/windows.py <knet.exe> <knet.ico> <version>
"""
import ctypes
import math
import struct
import sys
import zlib
from ctypes import wintypes

SIZES = [16, 20, 24, 32, 48, 64, 256]


def outline():
    """ui/icon.svg as line pieces in its 24 by 24 box: a padlock."""
    box = [(6, 11), (18, 11), (18, 20), (6, 20), (6, 11)]
    shackle = [(9, 11), (9, 8)]
    shackle += [(12 - 3 * math.cos(math.pi * i / 24), 8 - 3 * math.sin(math.pi * i / 24)) for i in range(1, 25)]
    shackle += [(15, 11)]
    return [(a, b) for line in (box, shackle) for a, b in zip(line, line[1:])]


def picture(size):
    """size x size BGRA rows, top first: the icon.svg stroke, round ends."""
    scale = size / 24
    half = max(1.75 * scale, 1.5) / 2
    segs = [((ax * scale, ay * scale), (bx * scale, by * scale)) for (ax, ay), (bx, by) in outline()]
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            px, py, near = x + 0.5, y + 0.5, 1e9
            for (ax, ay), (bx, by) in segs:
                dx, dy = bx - ax, by - ay
                t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
                near = min(near, math.hypot(px - ax - t * dx, py - ay - t * dy))
            alpha = max(0.0, min(1.0, half - near + 0.5))
            row += bytes((0xFF, 0x84, 0x0A, round(alpha * 255)))   # #0A84FF
        rows.append(bytes(row))
    return rows


def image(size):
    rows = picture(size)
    if size >= 256:
        raw = b''.join(b'\0' + bytes(c for i in range(0, len(r), 4) for c in (r[i + 2], r[i + 1], r[i], r[i + 3])) for r in rows)
        chunk = lambda k, d: struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    head = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    mask = bytes((size + 31) // 32 * 4) * size   # the alpha channel does the work
    return head + b''.join(reversed(rows)) + mask


def block(key, value=b'', kids=(), text=False):
    """One piece of VS_VERSIONINFO: length, value length, type, name, value, children."""
    pad = lambda b: b + bytes(-len(b) % 4)
    body = pad(bytes(6) + key.encode('utf-16-le') + b'\0\0') + value
    for kid in kids:
        body = pad(body) + kid
    return struct.pack('<HHH', len(body), len(value) // 2 if text else len(value), 1 if text or not value else 0) + body[6:]


def version_info(version):
    a, b, c = (int(x) for x in version.split('.'))
    fixed = struct.pack('<13I', 0xFEEF04BD, 0x10000, a << 16 | b, c << 16, a << 16 | b, c << 16, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    strings = {'CompanyName': 'Northtek', 'FileDescription': 'knet', 'FileVersion': version,
               'Comments': 'A private tunnel and network tools for this PC.', 'LegalCopyright': 'Copyright (C) 2026 Northtek. GPL-3.0-or-later.',
               'InternalName': 'knet', 'OriginalFilename': 'knet.exe', 'ProductName': 'knet', 'ProductVersion': version}
    table = block('040904B0', kids=[block(k, (v + '\0').encode('utf-16-le'), text=True) for k, v in strings.items()])
    return block('VS_VERSION_INFO', fixed, [block('StringFileInfo', kids=[table]),
                                            block('VarFileInfo', kids=[block('Translation', struct.pack('<HH', 0x409, 1200))])])


def manifest(version):
    """What Windows wants to know before the program runs: its boxes have the buttons of today, nothing it shows is
    stretched on a display with another scale, it runs with the rights of whoever started it, and was made for
    Windows 10 and 11."""
    return f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Northtek.knet" version="{version}.0" processorArchitecture="amd64"/>
  <description>knet</description>
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
  </application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </windowsSettings></application>
</assembly>
'''.encode()


def main():
    exe, ico, version = sys.argv[1:4]
    images = [(s, image(s)) for s in SIZES]

    at = 6 + 16 * len(images)
    head, body = struct.pack('<HHH', 0, 1, len(images)), b''
    for size, data in images:
        head += struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(data), at)
        at += len(data)
        body += data
    with open(ico, 'wb') as f:
        f.write(head + body)

    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.BeginUpdateResourceW.restype = wintypes.HANDLE
    k.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    k.UpdateResourceW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wintypes.WORD, ctypes.c_char_p, wintypes.DWORD]
    k.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    h = k.BeginUpdateResourceW(exe, False)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())

    def put(kind, name, data):
        if not k.UpdateResourceW(h, kind, name, 0x409, data, len(data)):
            raise ctypes.WinError(ctypes.get_last_error())

    group = struct.pack('<HHH', 0, 1, len(images))
    for n, (size, data) in enumerate(images, 1):
        put(3, n, data)                                                                             # RT_ICON
        group += struct.pack('<BBBBHHIH', size % 256, size % 256, 0, 0, 1, 32, len(data), n)
    put(14, 1, group)                                                                               # RT_GROUP_ICON
    put(16, 1, version_info(version))                                                               # RT_VERSION
    put(24, 1, manifest(version))                                                                   # RT_MANIFEST
    if not k.EndUpdateResourceW(h, False):
        raise ctypes.WinError(ctypes.get_last_error())

    # the subsystem in the PE header: 2 is a program with windows, so no console
    with open(exe, 'r+b') as f:
        f.seek(0x3C)
        pe = struct.unpack('<I', f.read(4))[0]
        f.seek(pe)
        assert f.read(4) == b'PE\0\0', 'not a Windows program'
        f.seek(pe + 24 + 68)
        assert struct.unpack('<H', f.read(2))[0] in (2, 3)
        f.seek(pe + 24 + 68)
        f.write(struct.pack('<H', 2))

    system32_only(exe)


def system32_only(exe):
    """DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32: a DLL put beside
    knet.exe is not loaded, not even before main when it runs with rights."""
    with open(exe, 'r+b') as f:
        d = f.read()
        pe = struct.unpack_from('<I', d, 0x3C)[0]
        sections, = struct.unpack_from('<H', d, pe + 6)
        optional, = struct.unpack_from('<H', d, pe + 20)
        assert struct.unpack_from('<H', d, pe + 24)[0] == 0x20B, 'not a 64 bit program'
        rva, = struct.unpack_from('<I', d, pe + 24 + 112 + 8 * 10)          # load configuration
        for i in range(sections):
            size, at, raw_size, raw = struct.unpack_from('<IIII', d, pe + 24 + optional + 40 * i + 8)
            if rva and at <= rva < at + max(size, raw_size):
                config = rva - at + raw
                assert struct.unpack_from('<I', d, config)[0] >= 0x50, 'the load configuration is too short'
                f.seek(config + 0x4E)
                f.write(struct.pack('<H', 0x800))
                return
    raise SystemExit('knet.exe has no load configuration, so planted DLLs cannot be kept out.')


main()
