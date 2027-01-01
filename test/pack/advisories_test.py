# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""pack/advisories.py, which asks osv.dev about the libraries inside knet. Nothing here goes
online: a stand-in answers in place of osv.dev.

    python -I test/pack/advisories_test.py
"""
import importlib.util, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(ROOT, "pack", "advisories.py")
bad = []


def check(name, ok, note=""):
    print(("ok   " if ok else "FAIL ") + name + (" [%s]" % str(note)[:300] if note and not ok else ""), flush=True)
    if not ok:
        bad.append(name)


def end():
    print("%d failed" % len(bad) if bad else "all passed")
    sys.exit(1 if bad else 0)


if not os.path.isfile(SCRIPT):
    check("pack/advisories.py is there", False)
    end()
spec = importlib.util.spec_from_file_location("advisories", SCRIPT)
adv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adv)

NOTICES = """# Third-party notices

| Part | Where | Licence | Source |
|---|---|---|---|
| Wintun by WireGuard LLC | wintun.dll | Wintun Prebuilt Binaries License | <https://www.wintun.net> |

## Rust crates

Where a crate offers a choice of licences, one is named here.

| Crate | Version | Licence | Source |
|---|---|---|---|
| aead | 0.6.1 | MIT | <https://github.com/RustCrypto/traits> |
| rustls-pemfile | 2.2.0 | MIT | <https://github.com/rustls/pemfile> |
"""
LOCK = """version = 4

[[package]]
name = "tokio"
version = "1.53.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "bytes",
]

[[package]]
name = "bytes"
version = "1.11.1"

[[package]]
name = "bytes"
version = "1.11.1"
"""


class Osv:
    """Answers as osv.dev does. holes: {(crate, version): [id, ...]}."""

    def __init__(self, holes, cut=False, down=False):
        self.holes, self.cut, self.down, self.posts = holes, cut, down, []

    def __call__(self, url, body=None):
        if self.down:
            raise OSError("no route")
        if body is not None:
            self.posts.append((url, body))
            results = []
            for q in body["queries"]:
                ids = self.holes.get((q["package"]["name"], q["version"]), [])
                r = {"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids]} if ids else {}
                if self.cut and ids:
                    r["next_page_token"] = "more"
                results.append(r)
            return {"results": results}
        i = url.rsplit("/", 1)[1]
        return {"id": i, "summary": "what is wrong with " + i,
                "affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}]}]}


def run(args, osv, accepted=""):
    out = io.StringIO()
    code = adv.run(args, osv, out, accepted)
    return code, out.getvalue()


# --- which crates ---------------------------------------------------------------------

check("the crates of the notices are the rows under 'Rust crates', and no others",
      adv.crates_in_notices(NOTICES) == [("aead", "0.6.1"), ("rustls-pemfile", "2.2.0")], adv.crates_in_notices(NOTICES))
with open(os.path.join(ROOT, "THIRD-PARTY-NOTICES.md"), encoding="utf-8") as f:
    real = adv.crates_in_notices(f.read())
check("the real notices give more than a hundred crates, each with a version",
      len(real) > 100 and all(v[:1].isdigit() for _, v in real) and len(set(real)) == len(real), len(real))
check("a lock file gives each crate once", adv.crates_in_lock(LOCK) == [("bytes", "1.11.1"), ("tokio", "1.53.3")], adv.crates_in_lock(LOCK))
try:
    adv.crates_in_notices("# Third-party notices\n\nnothing here\n")
    check("notices without the list of crates are refused", False)
except ValueError:
    check("notices without the list of crates are refused", True)

# --- asking ---------------------------------------------------------------------------

osv = Osv({("rustls-pemfile", "2.2.0"): ["RUSTSEC-1"]})
found = adv.find([("aead", "0.6.1"), ("rustls-pemfile", "2.2.0")], osv)
check("one question for all crates, each with its version and 'crates.io'",
      len(osv.posts) == 1 and osv.posts[0][0].endswith("/v1/querybatch") and osv.posts[0][1]["queries"] ==
      [{"package": {"name": "aead", "ecosystem": "crates.io"}, "version": "0.6.1"},
       {"package": {"name": "rustls-pemfile", "ecosystem": "crates.io"}, "version": "2.2.0"}], osv.posts)
check("a notice comes back with its crate, its id, the fixed version and what it says",
      found == [{"crate": "rustls-pemfile", "version": "2.2.0", "id": "RUSTSEC-1", "fixed": ["9.9.9"], "summary": "what is wrong with RUSTSEC-1"}], found)

many = [("crate%d" % i, "1.0.0") for i in range(1200)]
osv = Osv({("crate1100", "1.0.0"): ["RUSTSEC-2"]})
found = adv.find(many, osv)
check("more crates than osv.dev takes at once are asked in parts, and none is left out",
      len(osv.posts) > 1 and all(len(b["queries"]) <= 1000 for _, b in osv.posts) and sum(len(b["queries"]) for _, b in osv.posts) == 1200
      and [(n["crate"], n["id"]) for n in found] == [("crate1100", "RUSTSEC-2")], (len(osv.posts), found))

try:
    adv.find([("aead", "0.6.1")], Osv({("aead", "0.6.1"): ["RUSTSEC-3"]}, cut=True))
    check("an answer that was cut short is an error, not an all-clear", False)
except adv.Unsure:
    check("an answer that was cut short is an error, not an all-clear", True)

# --- the command ----------------------------------------------------------------------

notices = os.path.join(HERE, "out", "notices.md")
lock = os.path.join(HERE, "out", "Cargo.lock")
os.makedirs(os.path.dirname(notices), exist_ok=True)
with open(notices, "w", encoding="utf-8") as f:
    f.write(NOTICES)
with open(lock, "w", encoding="utf-8") as f:
    f.write(LOCK)

code, said = run([notices], Osv({}))
check("no notice: it ends with 0 and says how many crates it asked about", code == 0 and "2 crates" in said, (code, said))
code, said = run([notices], Osv({("rustls-pemfile", "2.2.0"): ["RUSTSEC-1"]}))
check("a notice: it ends with 1 and names the crate, the id and the fixed version",
      code == 1 and "rustls-pemfile 2.2.0" in said and "RUSTSEC-1" in said and "9.9.9" in said, (code, said))
code, said = run([notices], Osv({("rustls-pemfile", "2.2.0"): ["RUSTSEC-1"]}), "# known\nRUSTSEC-1  no longer maintained, no hole known\n")
check("a notice that is on the list of known ones does not stop a release, and its reason is shown",
      code == 0 and "RUSTSEC-1" in said and "no longer maintained, no hole known" in said, (code, said))
code, said = run([notices], Osv({("rustls-pemfile", "2.2.0"): ["RUSTSEC-1", "RUSTSEC-9"]}), "RUSTSEC-1  no longer maintained\n")
check("a new notice beside a known one still stops it", code == 1 and "RUSTSEC-9" in said, (code, said))
code, said = run([notices], Osv({}), "RUSTSEC-1  no longer maintained\n")
check("a known notice that is gone is pointed out, so that the list does not grow old",
      code == 0 and "RUSTSEC-1" in said and "no longer" in said.lower(), (code, said))
code, said = run(["--lock", lock], Osv({("tokio", "1.53.3"): ["RUSTSEC-4"]}))
check("--lock reads lock files", code == 1 and "tokio 1.53.3" in said and "2 crates" in said, (code, said))
code, said = run([notices], Osv({}, down=True))
check("osv.dev not reachable: it ends with 2 and says so in a sentence", code == 2 and "osv.dev" in said and "Traceback" not in said, (code, said))
code, said = run([notices], Osv({("aead", "0.6.1"): ["RUSTSEC-3"]}, cut=True))
check("an answer cut short ends with 2", code == 2, (code, said))
code, said = run([os.path.join(HERE, "out", "missing.md")], Osv({}))
check("a file that is not there ends with 2 and is named", code == 2 and "missing.md" in said, (code, said))

with open(os.path.join(ROOT, "pack", "advisories-known.txt"), encoding="utf-8") as f:
    known = adv.known(f.read())
check("every known notice in the repository has a reason", all(len(why) > 10 for why in known.values()), known)
end()
