# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Firmware for the Windows test machine, from the same package as QEMU, checked against the
# published hash. Run with: python -I fetch.py
import importlib.util, os, re, shutil, sys, tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("linuxvm", os.path.join(HERE, "..", "..", "linux", "vm", "fetch.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

HOME = os.path.join(base.TOOLS, "winvm")
FW = os.path.join(HOME, "fw")
WANT = re.compile(r"^(edk2-x86_64-code\.fd|edk2-i386-vars\.fd|efi-e1000e\.rom|efi-virtio\.rom|kvmvapic\.bin|vgabios-stdvga\.bin|bios-256k\.bin)$")


def firmware():
    if os.path.exists(os.path.join(FW, "done")):
        return
    base.fetch_qemu()
    os.makedirs(FW, exist_ok=True)
    f = base.packages()["mingw-w64-ucrt-x86_64-qemu"]
    path = os.path.join(HOME, f["%FILENAME%"][0].replace("~", "_"))
    base.get(base.MSYS + f["%FILENAME%"][0].replace("~", "%7E"), path)
    if base.digest(path, "sha256") != f["%SHA256SUM%"][0]:
        os.remove(path)
        sys.exit("The download of the firmware does not match its published hash. Run this again.")
    got = []
    with tarfile.open(path, "r:*") as t:
        for m in t:
            name = m.name.split("/")
            if m.isfile() and name[1:3] == ["share", "qemu"] and len(name) == 4 and WANT.match(name[-1]):
                with t.extractfile(m) as src, open(os.path.join(FW, name[-1]), "wb") as out:
                    shutil.copyfileobj(src, out)
                got.append(name[-1])
    os.remove(path)
    open(os.path.join(FW, "done"), "w").close()
    print("firmware:", " ".join(sorted(got)), "from", f["%VERSION%"][0], "hash ok")


if __name__ == "__main__":
    firmware()
