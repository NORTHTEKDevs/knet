# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Fails when a Windows program needs a library that a fresh Windows does not have.
#
#   python -I pack/needs.py <program.exe>
#
# Everything named here is a part of every Windows 10 and 11. VCRUNTIME140.dll is not: most
# computers have it only because another program brought it (pack/crt.sh puts it into knet).
import struct, sys

WINDOWS = {"kernel32.dll", "ntdll.dll", "advapi32.dll", "user32.dll", "shell32.dll", "gdi32.dll", "ole32.dll",
           "ws2_32.dll", "bcrypt.dll", "bcryptprimitives.dll", "crypt32.dll", "secur32.dll", "ncrypt.dll",
           "iphlpapi.dll", "fwpuclnt.dll", "winhttp.dll", "dnsapi.dll", "userenv.dll", "rasapi32.dll",
           "psapi.dll", "ucrtbase.dll", "version.dll", "wtsapi32.dll", "comctl32.dll", "wlanapi.dll"}


def needs(path):
    with open(path, "rb") as f:
        d = f.read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    count, size = struct.unpack_from("<H", d, pe + 6)[0], struct.unpack_from("<H", d, pe + 20)[0]
    table = pe + 24 + (112 if struct.unpack_from("<H", d, pe + 24)[0] == 0x20B else 96)
    parts = [struct.unpack_from("<IIII", d, pe + 24 + size + 40 * i + 8) for i in range(count)]

    def at(rva):
        for long, start, raw, place in parts:
            if start <= rva < start + max(long, raw):
                return rva - start + place
        raise ValueError("no section holds %x" % rva)

    found = set()
    for entry, step, name in (1, 20, 12), (13, 32, 4):      # what it needs at its start, and what it loads later
        rva = struct.unpack_from("<I", d, table + 8 * entry)[0]
        o = at(rva) if rva else 0
        while rva and (n := struct.unpack_from("<I", d, o + name)[0]):
            found.add(d[at(n):d.index(b"\0", at(n))].decode().lower())
            o += step
    return found


missing = sorted(n for n in needs(sys.argv[1]) if n not in WINDOWS and not n.startswith("api-ms-win-"))
if missing:
    sys.exit("%s needs %s, which a fresh Windows does not have." % (sys.argv[1], ", ".join(missing)))
