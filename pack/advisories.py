# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Asks the advisory database at https://osv.dev whether a library inside knet has a published
security notice. Run it before every release.

    python -I pack/advisories.py                          the crates in THIRD-PARTY-NOTICES.md
    python -I pack/advisories.py <notices file>
    python -I pack/advisories.py --lock <Cargo.lock> ...  every crate of these lock files

`cargo audit` does not find knet's lock file, because it is part of runtime/kryos-1.4.1.patch.
THIRD-PARTY-NOTICES.md names what is inside knet.exe and the server program. A lock file (after
sh setup.sh: .tools/kryos-src/compiler/Cargo.lock) also names what only the compiler is built with.

It ends with 0 when there is no notice, or only notices that pack/advisories-known.txt lists with
the reason why they do not hold up a release; with 1 when there is a new one; with 2 when it could
not find out. What goes to osv.dev: the names and versions of the crates, and nothing else.
"""
import json, os, re, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OSV = "https://api.osv.dev/v1"
AT_ONCE = 1000      # as many as osv.dev takes in one question


class Unsure(Exception):
    """The answer does not say whether there is a notice."""


def crates_in_notices(text):
    """(name, version) of every row under "## Rust crates"."""
    _, found, rest = text.partition("\n## Rust crates")
    if not found:
        raise ValueError("there is no list of Rust crates in it")
    crates = []
    for line in rest.splitlines()[1:]:
        if line.startswith("## "):
            break
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) >= 2 and cells[0] != "Crate" and not cells[0].startswith("---"):
            crates.append((cells[0], cells[1]))
    return crates


def crates_in_lock(text):
    return sorted(set(re.findall(r'\[\[package\]\]\s+name = "([^"]+)"\s+version = "([^"]+)"', text)))


def known(text):
    """{id: reason} of pack/advisories-known.txt."""
    out = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            name, _, why = line.strip().partition(" ")
            out[name] = why.strip()
    return out


def ask(url, body=None):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "knet-advisories"})
    with urllib.request.urlopen(r, timeout=60) as f:
        return json.load(f)


def find(crates, ask):
    """The notices for these crates: crate, version, id, fixed (versions), summary."""
    out = []
    for at in range(0, len(crates), AT_ONCE):
        part = crates[at:at + AT_ONCE]
        answer = ask(OSV + "/querybatch", {"queries": [{"package": {"name": n, "ecosystem": "crates.io"}, "version": v} for n, v in part]})
        results = answer.get("results") or []
        if len(results) != len(part):
            raise Unsure("osv.dev answered for %d of %d crates" % (len(results), len(part)))
        for (name, version), result in zip(part, results):
            if result.get("next_page_token"):
                raise Unsure("the answer for %s %s was cut short" % (name, version))
            for vuln in result.get("vulns") or []:
                more = ask(OSV + "/vulns/" + vuln["id"])
                fixed = sorted({e["fixed"] for a in more.get("affected") or [] for r in a.get("ranges") or []
                                for e in r.get("events") or [] if e.get("fixed")})
                out.append({"crate": name, "version": version, "id": vuln["id"], "fixed": fixed, "summary": more.get("summary") or ""})
    return out


def run(args, ask, out, known_text):
    def say(text):
        print(text, file=out)

    lock = args[:1] == ["--lock"]
    files = args[1:] if lock else args or [os.path.join(ROOT, "THIRD-PARTY-NOTICES.md")]
    if not files:
        say("advisories: --lock needs the path of a Cargo.lock")
        return 2
    crates = []
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                crates += (crates_in_lock if lock else crates_in_notices)(f.read())
        except (OSError, ValueError) as e:
            say("advisories: %s could not be used: %s" % (path, e))
            return 2
    crates = sorted(set(crates))
    try:
        found = find(crates, ask)
    except (OSError, ValueError, KeyError, Unsure) as e:
        say("advisories: osv.dev gave no answer to rely on, so nothing is known: %s" % e)
        return 2
    say("%d crates asked about at osv.dev" % len(crates))
    reasons, new, seen = known(known_text), 0, set()
    for n in found:
        why = reasons.get(n["id"])
        seen.add(n["id"])
        new += 0 if why else 1
        say("%s %s %s | %s | fixed in %s | %s" % ("known:" if why else "NEW:  ", n["crate"], n["version"], n["id"],
                                                 ", ".join(n["fixed"]) or "no version yet", n["summary"][:110]))
        if why:
            say("       " + why)
    if not lock:
        for name in reasons:
            if name not in seen:
                say("no longer found, take it off pack/advisories-known.txt: " + name)
    say("%d new, %d known" % (new, len(found) - new))
    return 1 if new else 0


if __name__ == "__main__":
    try:
        with open(os.path.join(HERE, "advisories-known.txt"), encoding="utf-8") as f:
            listed = f.read()
    except OSError:
        listed = ""
    sys.exit(run(sys.argv[1:], ask, sys.stdout, listed))
