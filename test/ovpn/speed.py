# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Data packets sealed and opened in one second, on one thread.

python -P -E speed.py ovpntest.exe"""
import os, struct, sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import certs
from fake import *

exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
build = os.path.join(here, "build")
os.makedirs(build, exist_ok=True)


def main():
    ca = certs.Authority("knet test ca")
    pem = os.path.join(build, "speed-server.pem")
    with open(pem, "w") as f:
        f.write("".join(ca.leaf("server.knet.test", True)))
    bad = 0
    for cipher in ("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC", "AES-256-CBC"):
        with Pair(Server(pem, ca.pem, cipher=cipher, auth="SHA1"), "data-ciphers " + cipher, exe=exe).up() as p:
            size, n = 1400, 20000
            best = [10 ** 9, 10 ** 9]
            for _ in range(3):
                p.c.call(b"Z", struct.pack(">I", n) + inner(size))
                out, both, good = struct.unpack("<3q", p.c.found[:24])
                bad += good != n
                best = [min(best[0], out), min(best[1], both - out)]
            out, back = [n / max(1, x) * 1000 for x in best]
            print("%-4s %s%s: %d packets a second out, %d in (%.2f and %.2f Gbit/s with %d bytes each)" % (
                "ok" if good == n else "FAIL", cipher, " with SHA1" if "CBC" in cipher else "", out, back, out * size * 8 / 1e9, back * size * 8 / 1e9, size), flush=True)
    return 1 if bad or Core.finish() else 0


if __name__ == "__main__":
    sys.exit(main())
