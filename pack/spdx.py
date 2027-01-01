# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Puts the licence and copyright lines at the top of every source file that has none.
#
#   python -I pack/spdx.py             add the missing lines
#   python -I pack/spdx.py --check     change nothing; list what is missing, fail if anything is
#
# GPL-3.0-or-later for knet, Apache-2.0 for runtime/, which are changes to Kryos. The source
# files are those git knows or would add, so build copies that .gitignore names are left alone.
# runtime/kryos-1.4.1.patch changes files of Kryos, which carry Kryos' own lines.
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAG = "SPDX-License-Identifier:"
OWNER = "Copyright (C) 2026 Northtek"
MARK = {".kry": "// %s", ".rs": "// %s", ".js": "// %s", ".mjs": "// %s", ".py": "# %s", ".sh": "# %s",
        ".ps1": "# %s", ".cmd": "@rem %s", ".css": "/* %s */"}
BOM = b"\xef\xbb\xbf"


def licence(path):
    return "Apache-2.0" if path.startswith("runtime/") else "GPL-3.0-or-later"


def header(path, ext):
    return [MARK[ext] % (TAG + " " + licence(path)), MARK[ext] % OWNER]


def sources():
    r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                       capture_output=True)
    if r.returncode:
        sys.exit("pack/spdx.py needs a git checkout: " + r.stderr.decode(errors="replace").strip())
    for path in sorted(set(r.stdout.decode("utf-8").split("\0"))):
        ext = os.path.splitext(path)[1].lower()
        if ext in MARK and os.path.isfile(os.path.join(ROOT, path)):
            yield path, ext


def after(lines, ext):
    """How many lines have to stay above the header."""
    first = lines[0].lower() if lines else b""
    if first.startswith(b"#!") and not first.startswith(b"#!["):
        n = 1
    elif ext == ".cmd" and first.startswith(b"@echo"):
        n = 1
    elif ext == ".css" and first.startswith(b"@charset"):
        n = 1
    else:
        n = 0
    if ext == ".py" and len(lines) > n and re.match(rb"[ \t]*#.*coding[:=]", lines[n]):
        n += 1
    return n


def one(path, ext, check):
    """What is wrong with the file, or None; puts it right unless only checking."""
    full = os.path.join(ROOT, path)
    with open(full, "rb") as h:
        data = h.read()
    bom = BOM if data.startswith(BOM) else b""
    body = data[len(bom):]
    if not body.strip():
        return None
    lines = body.splitlines(keepends=True)
    top = b"".join(lines[:8]).decode("utf-8", "replace")
    said = re.search(TAG + r" *([A-Za-z0-9.+-]+)", top)
    if said and said[1] != licence(path):
        return "%s: says %s, should be %s (put right by hand)" % (path, said[1], licence(path))
    missing = [x for x, there in zip(header(path, ext), (said, "Copyright (C)" in top)) if not there]
    if not missing:
        return None
    if not check:
        end = b"\r\n" if b"\r\n" in body else b"\n"
        at = after(lines, ext)
        if said:  # only the copyright line is missing: below the licence line
            at = next(i for i, x in enumerate(lines) if TAG.encode() in x) + 1
        head = b"".join(lines[:at])
        if head and not head.endswith(b"\n"):
            head += end
        new = b"".join(x.encode() + end for x in missing)
        with open(full, "wb") as h:
            h.write(bom + head + new + b"".join(lines[at:]))
    return "%s: no %s" % (path, "licence line" if not said else "copyright line")


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: python -I pack/spdx.py [--check]")
    check = bool(sys.argv[1:])
    wrong = [w for w in (one(path, ext, check) for path, ext in sources()) if w]
    for w in wrong:
        print(w)
    print("%d %s" % (len(wrong), "without the right lines" if check else "files changed or to see"))
    if check and wrong:
        sys.exit(1)


if __name__ == "__main__":
    main()
