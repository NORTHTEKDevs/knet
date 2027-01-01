# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Writes pack/licences.txt and THIRD-PARTY-NOTICES.md: the parts made by others that knet
# ships or has inside, and their licences.
#
#   python -I pack/licences.py [folder of the Kryos source]
#
# The folder is the one setup.sh makes, ${KNET_TOOLS:-<repository>/.tools}/kryos-src: Kryos
# with knet's changes from runtime/ on it. It is only read: cargo works on a copy in the
# temporary folder. The crates and their licence files come from where setup.sh lets cargo
# keep them (<tools>/cargo-home), without network. They are all there after sh setup.sh.
# Run this again when the runtime's crates change; package.sh only copies the result.
import glob, os, re, shutil, subprocess, sys, tempfile, textwrap

try:
    import tomllib
except ImportError:
    sys.exit("pack/licences.py: this needs Python 3.11 or newer.")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KRYOS_URL = "https://github.com/NORTHTEKDevs/kryos-lang"
KRYOS_COMMIT = "3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557"
TRACKERS_URL = "https://github.com/AdguardTeam/AdGuardSDNSFilter"
# as linux/build.sh builds the runtime
TARGETS = (("x86_64-pc-windows-msvc", []),
           ("x86_64-unknown-linux-musl", ["--no-default-features", "--features", "crypto,tls"]))
# One licence is enough where a crate offers a choice; the shortest that asks for the least.
WISH = ["0BSD", "Unlicense", "CC0-1.0", "Zlib", "MIT-0", "MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0",
        "Unicode-3.0", "Apache-2.0"]
FILES = {"MIT": r"mit", "Apache-2.0": r"apache", "Unlicense": r"unlicense", "Zlib": r"zlib", "0BSD": r"0?bsd",
         "BSD-2-Clause": r"bsd", "BSD-3-Clause": r"bsd", "ISC": r"isc", "BSL-1.0": r"boost|bsl", "CC0-1.0": r"cc0",
         "Unicode-3.0": r"unicode", "MIT-0": r"mit"}
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""


def stop(why):
    sys.exit("pack/licences.py: " + why)


def file(*parts):
    path = os.path.join(*parts)
    if not os.path.isfile(path):
        stop("%s is missing." % path)
    with open(path, encoding="utf-8-sig", errors="replace") as h:
        return "\n".join(x.rstrip() for x in h.read().replace("\r", "").split("\n")).strip("\n")


def kryos_folders():
    """The compiler folder (the cargo workspace) and Kryos's own LICENSE file."""
    tools = os.environ.get("KNET_TOOLS") or os.path.join(ROOT, ".tools")
    given = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(tools, "kryos-src"))
    for folder in (os.path.join(given, "compiler"), given):
        if os.path.isfile(os.path.join(folder, "Cargo.toml")):
            return folder, os.path.join(os.path.dirname(folder), "LICENSE")
    stop("there is no Kryos source at %s. Run sh setup.sh first, or give the folder of the Kryos source." % given)


def copy_of(folder, temp):
    """The Kryos workspace as setup.sh builds it. The original is only read."""
    to = os.path.join(temp, "compiler")
    shutil.copytree(folder, to, ignore=shutil.ignore_patterns("target", "fuzz", "NUL"))
    if not os.path.isfile(os.path.join(to, "crates", "kryos-stdlib-native", "src", "ovpn.rs")):
        stop("the Kryos source at %s does not have knet's changes. Run sh setup.sh first." % folder)
    return to


def cargo_env():
    """As setup.sh runs cargo: its own folder for the crates, and the Rust of rust-toolchain.toml."""
    env = os.environ.copy()
    home = os.path.join(os.environ.get("KNET_TOOLS") or os.path.join(ROOT, ".tools"), "cargo-home")
    if os.path.isdir(home):
        env["CARGO_HOME"] = home
    rust = re.search(r'(?m)^channel\s*=\s*"([^"]+)"', file(ROOT, "rust-toolchain.toml"))
    if rust:
        env["RUSTUP_TOOLCHAIN"] = rust[1]
    return env


def cargo(*words):
    try:
        r = subprocess.run(["cargo", *words, "--offline", "--locked"], cwd=WORK, capture_output=True, text=True,
                           encoding="utf-8", env=cargo_env())
    except FileNotFoundError:
        stop("cargo was not found. Install Rust first.")
    if r.returncode:
        stop("cargo does not have all the crates of the Kryos source yet. Run sh setup.sh and try again. "
             "Cargo said:\n%s" % r.stderr.strip())
    return r.stdout


def linked():
    """The crates that end up in the program for Windows or in the one for Linux, with what cargo knows of them."""
    found = {}
    for target, features in TARGETS:
        out = cargo("tree", "-p", "kryos-stdlib-native", "-e", "normal", "--prefix", "none", "--target", target,
                    *features)
        for line in out.splitlines():
            m = re.match(r"(\S+) v(\S+)", line)
            if m and "(proc-macro)" not in line and not m[1].startswith("kryos-") and (m[1], m[2]) not in found:
                found[m[1], m[2]] = crate(m[1], m[2])
    return found


def crate(name, version):
    """What a crate says of itself, in its own Cargo.toml where cargo keeps it. (cargo metadata would
    ask for every crate of the workspace, also those only its tests use, which nobody has fetched.)"""
    home = cargo_env().get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
    for manifest in glob.glob(os.path.join(home, "registry", "src", "*", "%s-%s" % (name, version), "Cargo.toml")):
        with open(manifest, "rb") as h:
            package = tomllib.load(h).get("package", {})
        return {"license": package.get("license"), "repository": package.get("repository"),
                "authors": package.get("authors") or [], "manifest_path": manifest}
    stop("cargo does not have the crate %s %s yet. Run sh setup.sh and try again." % (name, version))


def choose(said):
    """'MIT OR Apache-2.0' -> ['MIT']; 'A AND B' -> both."""
    said = said.replace("/", " OR ").replace("(", " ( ").replace(")", " ) ")
    parts, depth, part = [], 0, []
    for w in said.split():
        depth += (w == "(") - (w == ")")
        if w == "AND" and depth == 0:
            parts.append(part)
            part = []
        elif w not in "()":
            part.append(w)
    parts.append(part)
    out = []
    for p in parts:
        ids = [x for x in " ".join(p).replace(" WITH ", "-WITH-").split() if x not in ("OR", "AND")]
        best = [x for x in WISH if x in ids]
        out.append(best[0] if best else ids[0])
    return out


# C code that a crate carries in a folder of its own, under a notice of its own
EXTRA = {"libmimalloc-sys": "c_src/mimalloc/*/LICENSE", "ring": "third_party/fiat/LICENSE"}


def texts(folder, ids):
    if not os.path.isdir(folder):
        stop("the crate folder %s is missing. Run sh setup.sh and then KNET_LINUX=1 sh package.sh." % folder)
    found = [f for f in sorted(os.listdir(folder)) if re.match(r"(licen[sc]e|copying|notice|copyright|unlicense)", f, re.I)
             and os.path.isfile(os.path.join(folder, f))]
    named = [f for f in found for i in ids if re.search(FILES.get(i, "$^"), f, re.I)]
    keep = named or [f for f in found if not re.search("apache", f, re.I)] or found
    keep += [f for f in found if re.match("notice|copyright", f, re.I) and f not in keep]
    return [file(folder, f).strip() for f in dict.fromkeys(keep)]


def write(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as h:
        h.write("\n".join(lines) + "\n")


KRYOS, KRYOS_LICENCE = kryos_folders()
kryos_licence = file(KRYOS_LICENCE)

rows, groups, bare = [], {}, []
with tempfile.TemporaryDirectory() as temp:
    WORK = copy_of(KRYOS, temp)
    for key, p in sorted(linked().items()):
        ids = list(dict.fromkeys(choose(p.get("license") or "")))
        got = texts(os.path.dirname(p["manifest_path"]), ids)
        if key[0] in EXTRA:
            more = sorted(glob.glob(os.path.join(os.path.dirname(p["manifest_path"]), EXTRA[key[0]])))
            if not more:
                stop("%s %s has no %s any more: look where its C code and that code's notice are now." % (key[0], key[1], EXTRA[key[0]]))
            got += [t for t in dict.fromkeys(file(f).strip() for f in more) if t not in got]
        rows.append((key[0], key[1], " and ".join(ids), p.get("repository") or "https://crates.io/crates/" + key[0]))
        if not got:
            bare.append((key, ids, ", ".join(p.get("authors") or [])))
        for t in got:
            groups.setdefault(t, []).append("%s %s" % key)
for key, ids, who in bare:
    if ids != ["MIT"]:
        print("no licence text found for %s %s (%s)" % (*key, " and ".join(ids)))
    groups.setdefault("Copyright (c) %s\n\n%s" % (who or "the authors of " + key[0], MIT), []).append("%s %s" % key)

# name, where it is, licence, source
PARTS = [
    ("Kryos %s: runtime and standard library, changed by knet", "inside knet.exe and the server program",
     "Apache-2.0", KRYOS_URL),
    ("Rust crates, listed below", "inside knet.exe and the server program", "see the list", "https://crates.io"),
    ("Rust standard library", "inside knet.exe and the server program", "MIT", "https://github.com/rust-lang/rust"),
    ("musl libc by Rich Felker and contributors", "inside the server program", "MIT and others", "https://musl.libc.org"),
    ("zig's runtime pieces", "inside the server program", "MIT", "https://github.com/ziglang/zig"),
    ("Microsoft C runtime", "inside knet.exe", "Microsoft's terms for Visual Studio",
     "https://visualstudio.microsoft.com"),
    ("Inter by Rasmus Andersson and contributors", "ui/fonts, and design/web/fonts in the source code", "SIL Open Font License 1.1",
     "https://github.com/rsms/inter"),
    ("Wintun by WireGuard LLC", "wintun.dll, beside the program", "Wintun Prebuilt Binaries License",
     "https://www.wintun.net"),
    ("AdGuard DNS filter by AdGuard and the authors of the lists in it", "trackers.txt, beside the program",
     "GPL-3.0", TRACKERS_URL),
]
version = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', file(KRYOS, "Cargo.toml"))
PARTS[0] = (PARTS[0][0] % (version[1] if version else "1.4.1"),) + PARTS[0][1:]

notes = [
    "Kryos: commit %s of %s, changed by knet with runtime/kryos-1.4.1.patch and the files in runtime/src. "
    "They are in knet's source code." % (KRYOS_COMMIT, KRYOS_URL),
    "Wintun: its licence is in wintun-LICENSE.txt beside wintun.dll in the download. wintun.dll is not changed.",
    "AdGuard DNS filter: the list is under the GNU General Public License version 3, the same text as knet's file "
    "LICENSE. It is not changed. Its source and the names of the lists in it are at " + TRACKERS_URL + " and in the "
    "comments of the file.",
    "SQLite is inside knet.exe too. It is in the public domain.",
]

line = "=" * 78
out = ["Parts made by others that are in knet", "",
       "knet is written in Kryos. These parts were made by others and are used under the",
       "licences below. Thank you to everybody who wrote them.", ""]
for name, where, licence, url in PARTS:
    out += [name, "    where:   " + where, "    licence: " + licence, "    source:  " + url, ""]
for note in notes:
    out += textwrap.wrap(note, 78, break_long_words=False, break_on_hyphens=False) + [""]
out += ["Rust crates inside the programs:", ""]
wide = max(len(a) + len(b) for a, b, _, _ in rows) + 3
for a, b, c, _ in rows:
    out.append("  " + (a + " " + b).ljust(wide) + c)
for t, who in sorted(groups.items(), key=lambda x: x[1][0]):
    out += ["", line] + textwrap.wrap("For: " + ", ".join(who), 78) + [line, "", t]
for name, text in (("Kryos", kryos_licence),
                   ("Inter", file(HERE, "OFL.txt")),
                   ("musl libc", file(HERE, "musl-COPYRIGHT")),
                   ("zig", file(HERE, "zig-LICENSE")),
                   ("The Rust standard library", "Copyright (c) The Rust Project Developers\n\n" + MIT)):
    out += ["", line, "For: " + name, line, "", text]
write(os.path.join(HERE, "licences.txt"), out)

md = ["# Third-party notices", "",
      "<!-- Written by pack/licences.py. Do not edit by hand. -->", "",
      "knet is written in Kryos. These parts were made by others and keep their own licences. The full licence",
      "texts are in [pack/licences.txt](pack/licences.txt), which the download carries as `licences.txt`.", "",
      "| Part | Where | Licence | Source |", "|---|---|---|---|"]
md += ["| %s | %s | %s | <%s> |" % part for part in PARTS]
md += [""] + [x for note in notes for x in (note, "")]
md += ["## Rust crates", "",
       "Where a crate offers a choice of licences, one is named here.", "",
       "| Crate | Version | Licence | Source |", "|---|---|---|---|"]
md += ["| %s | %s | %s | <%s> |" % row for row in rows]
write(os.path.join(ROOT, "THIRD-PARTY-NOTICES.md"), md)
print("%d crates, %d texts, %d KB" % (len(rows), len(groups), os.path.getsize(os.path.join(HERE, "licences.txt")) // 1024))
