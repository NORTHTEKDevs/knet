# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Downloads what the test machine needs into the tool folder (KNET_TOOLS, else .tools in the
# repository), from official sources,
# and checks every file against the published hash. Run with: python -I fetch.py
import concurrent.futures, hashlib, json, os, re, shutil, sys, tarfile, urllib.request, zipfile

TOOLS = os.path.abspath(os.environ.get("KNET_TOOLS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".tools"))
QEMU = os.path.join(TOOLS, "qemu")
VM = os.path.join(TOOLS, "vm")
MSYS = "https://repo.msys2.org/mingw/ucrt64/"
DEBIAN = "https://cloud.debian.org/images/cloud/trixie/latest/"
IMAGE = "debian-13-genericcloud-amd64.qcow2"
ZIG = "0.17.1"


def get(url, path=None):
    req = urllib.request.Request(url, headers={"User-Agent": "knet-builder"})
    with urllib.request.urlopen(req, timeout=120) as r:
        if path is None:
            return r.read()
        with open(path + ".part", "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
    os.replace(path + ".part", path)


def digest(path, kind):
    h = hashlib.new(kind)
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def packages():
    db = os.path.join(QEMU, "ucrt64.db")
    get(MSYS + "ucrt64.db", db)
    out = {}
    with tarfile.open(db, "r:*") as t:
        for m in t.getmembers():
            if not m.name.endswith("/desc"):
                continue
            fields = {}
            for block in t.extractfile(m).read().decode().strip().split("\n\n"):
                lines = block.split("\n")
                fields[lines[0]] = lines[1:]
            out[fields["%NAME%"][0]] = fields
    return out


def fetch_qemu():
    root = os.path.join(QEMU, "root")
    if os.path.exists(os.path.join(root, "done")):
        return
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    cache = os.path.join(QEMU, "packages")
    os.makedirs(cache, exist_ok=True)
    pk = packages()
    provides = {}
    for name, f in pk.items():
        for p in f.get("%PROVIDES%", []):
            provides[re.split("[<>=]", p)[0]] = name
    # ncurses is linked by qemu but missing from its dependency list
    want, queue = set(), ["mingw-w64-ucrt-x86_64-qemu", "mingw-w64-ucrt-x86_64-ncurses"]
    while queue:
        n = queue.pop()
        n = n if n in pk else provides[n]
        if n not in want:
            want.add(n)
            queue += [re.split("[<>=]", d)[0] for d in pk[n].get("%DEPENDS%", [])]

    def one(n):
        f = pk[n]
        path = os.path.join(cache, f["%FILENAME%"][0])
        if not os.path.exists(path):
            get(MSYS + f["%FILENAME%"][0].replace("~", "%7E"), path)
        if digest(path, "sha256") != f["%SHA256SUM%"][0]:
            os.remove(path)
            sys.exit("The download of " + n + " does not match its published hash. Run this again.")
        return path

    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        paths = list(ex.map(one, sorted(want)))
    size = sum(os.path.getsize(p) for p in paths)
    print("qemu: %d packages, %d MB downloaded, hashes ok" % (len(paths), size >> 20))
    for p in paths:
        with tarfile.open(p, "r:*") as t:
            for m in t:
                name = m.name.split("/")
                if not m.isfile() or len(name) < 3 or name[0] != "ucrt64" or ".." in name:
                    continue
                base = name[-1]
                if name[1] == "bin" and (base.endswith(".dll") or base in (
                        "qemu-system-x86_64w.exe", "qemu-img.exe")):
                    rel = os.path.join("bin", base)
                elif name[1:3] == ["share", "qemu"] and re.search(r"bios-256k|vgabios-stdvga|kvmvapic|linuxboot_dma|efi-virtio", base):
                    rel = os.path.join("share", base)
                else:
                    continue
                dst = os.path.join(root, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with t.extractfile(m) as src, open(dst, "wb") as out:
                    shutil.copyfileobj(src, out)
    open(os.path.join(root, "done"), "w").close()
    shutil.rmtree(cache)


def fetch_image():
    os.makedirs(VM, exist_ok=True)
    path = os.path.join(VM, IMAGE)
    if os.path.exists(path):
        return
    sums = get(DEBIAN + "SHA512SUMS").decode()
    want = next(l.split()[0] for l in sums.splitlines() if l.endswith(" " + IMAGE))
    get(DEBIAN + IMAGE, path + ".new")
    if digest(path + ".new", "sha512") != want:
        os.remove(path + ".new")
        sys.exit("The Debian image does not match its published hash. Run this again.")
    os.replace(path + ".new", path)
    print("image: %s, %d MB, hash ok" % (IMAGE, os.path.getsize(path) >> 20))


def fetch_zig():
    """The ziglang package from PyPI is a plain zip; nothing gets installed."""
    home = os.path.join(TOOLS, "zig")
    if os.path.exists(os.path.join(home, "ziglang", "zig.exe")):
        return
    os.makedirs(home, exist_ok=True)
    info = json.loads(get("https://pypi.org/pypi/ziglang/%s/json" % ZIG))
    wheel = next(f for f in info["urls"] if f["filename"].endswith("win_amd64.whl"))
    path = os.path.join(home, "zig.whl")
    get(wheel["url"], path)
    if digest(path, "sha256") != wheel["digests"]["sha256"]:
        os.remove(path)
        sys.exit("The zig download does not match its published hash. Run this again.")
    with zipfile.ZipFile(path) as z:
        z.extractall(home)
    print("zig %s: %d MB downloaded, hash ok" % (ZIG, os.path.getsize(path) >> 20))
    os.remove(path)


if __name__ == "__main__":
    if sys.argv[1:] == ["zig"]:
        fetch_zig()
        sys.exit()
    os.makedirs(QEMU, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        for job in [ex.submit(fetch_qemu), ex.submit(fetch_image)]:
            job.result()
