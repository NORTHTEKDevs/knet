# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Builds the JSON test, runs it, then holds the reader and writer against
Python's json on hand-picked and random input."""
import json, os, random, shutil, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
exe = os.path.join(here, "jsontest.exe")
hidden = subprocess.CREATE_NO_WINDOW
sys.stdout.reconfigure(encoding="utf-8")
bad = []


def check(name, ok, note=""):
    print(("ok   " if ok else "FAIL ") + name + (" " + note if note else ""), flush=True)
    if not ok:
        bad.append(name)


for f in ("mem.kry", "json.kry"):
    shutil.copy(os.path.join(root, "src", f), os.path.join(here, "src", f))
subprocess.run([os.environ.get("KRYOS") or os.path.join(root, "kryos", "bin", "kryos.exe"), "build", ".", "-o", exe], cwd=here, check=True)

r = subprocess.run([exe], capture_output=True, timeout=60, creationflags=hidden, cwd=here)
out = r.stdout.decode("utf-8")
print(out)
check("kryos part", r.returncode == 0 and "FAIL" not in out and "memory flat" in out)
with open(exe + ".out.json", encoding="utf-8") as f:
    written = json.load(f)
check("writer output parses", written == {"a": 'x"y\\z\n\r\té😀', "n": -42, "t": True, "z": None, "f": 0.5, "l": [1, {}, [], ""]})
os.remove(exe + ".out.json")
with open(exe + ".all.json", "rb") as f:
    all_bytes = f.read()
check("every byte escaped right", json.loads(all_bytes.decode("utf-8")) == ["".join(map(chr, range(1, 128))), "A\ufffd\ufffdB", "é€\U0001F600"] and all(b >= 32 for b in all_bytes))
os.remove(exe + ".all.json")


class Refuse(Exception):
    pass


def expected(raw):
    """What our reader should say: Python's answer, narrowed by our limits."""
    def pairs(p):
        if len({k for k, _ in p}) != len(p):
            raise Refuse()
        return dict(p)

    def no(_):
        raise Refuse()

    def walk(v, depth, count):
        count[0] += 1
        if count[0] > 1024:
            raise Refuse()
        if isinstance(v, str):
            v.encode("utf-8")
            if "\0" in v:
                raise Refuse()
            return v
        if isinstance(v, bool) or v is None:
            return v
        if isinstance(v, float):
            return "FLOAT"
        if isinstance(v, int):
            return v
        if depth >= 8:
            raise Refuse()
        if isinstance(v, list):
            return [walk(x, depth + 1, count) for x in v]
        return {walk(k, 8, [0]): walk(x, depth + 1, count) for k, x in v.items()}

    if not raw or len(raw) > 65536:
        raise Refuse()
    text = raw.decode("utf-8")
    v = json.loads(text, object_pairs_hook=pairs, parse_constant=no,
                   parse_int=lambda s: int(s) if len(s.lstrip("-")) <= 18 else 0.5)
    return walk(v, 0, [0])


cases = [
    b"", b" ", b"{}", b"[]", b"0", b"-0", b"01", b"1.", b".1", b"1e", b"1e+", b"1.5e-3", b"-", b"+1", b"NaN", b"Infinity",
    b"tru", b"truex", b"nul", b"{", b"[", b'"', b'"\\u12', b'"\\u', b'"\\', b'"\\uZZZZ"', b'"\\ud800"', b'"\\ud800x"',
    b'"\\ud800\\u0041"', b'"\\udc00"', b'"\\ud83d\\ude00"', b'"\\u0000"', b'"\\x41"', b'"a\nb"', b'"\xff"', b'"\xc0\xaf"',
    b'"\xed\xa0\x80"', b'"\xe2\x82"', b'"\xf4\x90\x80\x80"', b'"\xc3\xa9"', b'{"a":1,"a":2}', b'{"a":1,}', b"[1,]",
    b"[,1]", b'{a:1}', b'{"a" 1}', b'{"a":}', b"[1 2]", b"1 2", b"{}x", b"\xef\xbb\xbf{}", b"[" * 8 + b"]" * 8,
    b"[" * 9 + b"]" * 9, b"[" * 60000, b'{"a":' * 5000, b"[" + b"1," * 1022 + b"1]", b"[" + b"1," * 1023 + b"1]",
    b'"' + b"x" * 65534 + b'"', b'"' + b"x" * 65535 + b'"', b"123456789012345678", b"-123456789012345678901234567890",
    b"\x00", b"[1]\x00", b'{"\\u0041":1,"A":2}',
]
rng = random.Random(7)
seeds = [b'{"mode":"apps","names":["a","b\\u00e9"],"n":-12.5e3,"o":{"x":true,"y":null}}', '["é😀",[[1,2],{}]]'.encode()]
alphabet = b'{}[]",:\\u0123456789abcdefntr.-+eE \n\x00\xc3\xa9\xed\xa0\x80\xff'
for _ in range(20000):
    b = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 4)):
        i = rng.randrange(len(b) + 1)
        how = rng.randrange(4)
        if how == 0:
            b[i:i] = bytes([rng.choice(alphabet)])
        elif how == 1 and b:
            del b[i:i + rng.randint(1, 6)]
        elif how == 2 and i < len(b):
            b[i] = rng.randrange(256)
        else:
            b = b[:i]
    cases.append(bytes(b))
for _ in range(2000):
    cases.append(bytes(rng.choice(alphabet) for _ in range(rng.randint(1, 30))))

path = os.path.join(here, "cases.hex")
with open(path, "w", newline="\n") as f:
    f.write("\n".join(c.hex() if c else "-" for c in cases) + "\n")
r = subprocess.run([exe, path], capture_output=True, timeout=90, creationflags=hidden)
got = r.stdout.decode("utf-8").split("\n")[:-1]
check("never ends the process", r.returncode == 0 and len(got) == len(cases), "exit %d, %d of %d" % (r.returncode, len(got), len(cases)))
wrong = []
taken = 0
for raw, g in zip(cases, got):
    try:
        want = expected(raw)
    except (Refuse, ValueError, UnicodeError, RecursionError):
        want = Refuse
    if want is Refuse:
        ok = g.rstrip("\r") == "refused"
    else:
        taken += 1
        ok = g != "refused" and json.loads(g) == want
    if not ok:
        wrong.append((raw[:60], g[:60]))
check("agrees with python on %d cases, %d of them acceptable" % (len(cases), taken), not wrong, "%d differ: %r" % (len(wrong), wrong[:5]) if wrong else "")
os.remove(path)
print("FAILED: " + ", ".join(bad) if bad else "all passed")
sys.exit(1 if bad else 0)
