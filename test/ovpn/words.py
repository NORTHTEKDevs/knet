# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""One line of an .ovpn file into its words (ov_words): what OpenVPN's manual says
about quotes, backslashes and comments, and knet's own limits.

python -P -E words.py ovpntest.exe"""
import os, random, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
exe = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(here, "ovpntest.exe")
BAD = None
# a line, and its words (BAD: the line is not well made)
CASES = [
    ("", []), (" ", []), ("\t", []), ("a", ["a"]), ("a b", ["a", "b"]), ("  a   b  ", ["a", "b"]), ("a\tb", ["a", "b"]),
    ("a\r", ["a"]), ("a b\r", ["a", "b"]), ("a\x0bb\x0cc", ["a", "b", "c"]),
    # comments begin where a word would begin
    ("#", []), (";", []), ("# x", []), ("; x", []), ("a # x", ["a"]), ("a ; x", ["a"]), ("a #", ["a"]), ("a#b", ["a#b"]), ("a;b", ["a;b"]),
    # quotes
    ('""', [""]), ("''", [""]), ('"" a', ["", "a"]), ('a ""', ["a", ""]), ('"a b"', ["a b"]), ("'a b'", ["a b"]), ('"a" "b"', ["a", "b"]),
    ('"a\'b"', ["a'b"]), ("'a\"b'", ['a"b']), ('"#"', ["#"]), ("';'", [";"]),
    # what follows a closing quote is the next word, or a comment
    ('"a"b', ["a", "b"]), ("'a'b", ["a", "b"]), ('"a""b"', ["a", "b"]), ("''''", ["", ""]), ('"a"# c', ["a"]), ("'a';", ["a"]),
    # a quote inside a word without quotes is an ordinary byte
    ('a"b', ['a"b']), ("a'b", ["a'b"]), ('a"b c"d', ['a"b', 'c"d']), ('a"', ['a"']),
    # a quote that is never closed
    ('"a', BAD), ("'a", BAD), ('"', BAD), ("'", BAD), ('a "b', BAD), ("a 'b", BAD),
    # the backslash: before a backslash, a double quote or a blank
    ("\\\\", ["\\"]), ('\\"', ['"']), ("a\\ b", ["a b"]), ("a\\\\b", ["a\\b"]), ('a\\"b', ['a"b']), ("a\\\tb", ["a\tb"]), ("\\ ", [" "]), ("\\ a", [" a"]),
    ('"\\\\"', ["\\"]), ('"\\""', ['"']), ('"a\\ b"', ["a b"]), ('"C:\\\\Users\\\\me\\\\pass.txt"', ["C:\\Users\\me\\pass.txt"]),
    # before anything else it is out of place
    ("\\a", BAD), ("a\\b", BAD), ('"\\a"', BAD), ("\\#", BAD), ("a \\; b", BAD), ("C:\\Users", BAD),
    # with nothing behind it: out of place in a word, nothing where a word would begin
    ("a\\", BAD), ('"a\\', BAD), ('"a\\"', BAD), ("\\", []), ("a \\", ["a"]),
    # between single quotes it is an ordinary byte
    ("'\\'", ["\\"]), ("'\\\\'", ["\\\\"]), ("'a\\ b'", ["a\\ b"]), ("'C:\\Program Files\\x\\ca.crt'", ["C:\\Program Files\\x\\ca.crt"]), ("'a\\'b", ["a\\", "b"]),
    # as providers write them
    ("remote vpn.example.net 1194 udp", ["remote", "vpn.example.net", "1194", "udp"]), ('push "route 10.0.0.0 255.0.0.0"', ["push", "route 10.0.0.0 255.0.0.0"]),
    ("<ca>", ["<ca>"]), ("  </ca>  ", ["</ca>"]), ("a\x00b", ["a", "b"]),
]
CASES += [
    # the first 16 words, and the line is not read beyond them
    (" ".join("w%d" % i for i in range(16)), ["w%d" % i for i in range(16)]), (" ".join("w%d" % i for i in range(40)), ["w%d" % i for i in range(16)]),
    (" ".join("w%d" % i for i in range(16)) + ' "open \\x', ["w%d" % i for i in range(16)]), (" ".join("w%d" % i for i in range(15)) + ' "open', BAD),
    # 2048 bytes are the most a line has
    ("x" * 2048, ["x" * 2048]), ("x" * 2049, BAD), ('"' + "x" * 2046 + '"', ["x" * 2046]), ('"' + "x" * 2047 + '"', BAD), ("a " * 1024, ["a"] * 16), ("a " * 1024 + "b", BAD),
    (" ".join(["y" * 127] * 16), ["y" * 127] * 16), ("a\\ " * 682, ["a " * 682]),
]


def manual(line):
    """The same rules, written down a second time: the words, or BAD."""
    blank = " \t\n\x0b\x0c\r\x00"
    if len(line) > 2048:
        return BAD
    out, i, n = [], 0, len(line)
    while len(out) < 16:
        while i < n and line[i] in blank:
            i += 1
        if i == n or line[i] in "#;" or (line[i] == "\\" and i + 1 == n):
            break
        if line[i] == "'":
            end = line.find("'", i + 1)
            if end < 0:
                return BAD
            out.append(line[i + 1:end])
            i = end + 1
            continue
        quoted = line[i] == '"'
        i += quoted
        word = ""
        while True:
            if i == n:
                if quoted:
                    return BAD
                break
            c = line[i]
            if c == "\\":
                if i + 1 == n or line[i + 1] not in '\\"' + blank:
                    return BAD
                word += line[i + 1]
                i += 2
            elif quoted and c == '"':
                i += 1
                break
            elif not quoted and c in blank:
                break
            else:
                word += c
                i += 1
        out.append(word)
    return out


def ask(lines):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "lines.txt")
        with open(path, "w", newline="\n") as f:
            f.write("".join((x.encode("latin-1").hex() or "-") + "\n" for x in lines))
        said = subprocess.run([exe, "words", path], capture_output=True, text=True, timeout=120).stdout.split("\n")[:-1]
    assert len(said) == len(lines), (len(said), len(lines))
    out = []
    for row in said:
        parts = row.split(" ")
        out.append(BAD if parts[0] == "-1" else ["" if w == "-" else bytes.fromhex(w).decode("latin-1") for w in parts[1:]])
    return out


failed = 0
got = ask([line for line, _ in CASES])
for (line, want), have in zip(CASES, got):
    if have != want or manual(line) != want:
        failed += 1
        print("FAIL %r: %r, the test's own reader %r, should be %r" % (line[:60], have if have is None else [w[:40] for w in have], manual(line), want))
# by chance, against the rules written down a second time
seed = int(os.environ.get("KNET_SEED", "0")) or random.SystemRandom().randrange(1 << 30)
r = random.Random(seed)
letters = ["a", "b", " ", " ", "\t", '"', '"', "'", "'", "\\", "\\", "#", ";", "\r", "c", "\x00"]
lines = ["".join(r.choice(letters) for _ in range(r.randint(0, 14))) for _ in range(40000)]
lines += ["".join(r.choice(letters + ["<", ">", "z"]) for _ in range(r.randint(10, 80))) for _ in range(5000)]
wrong = [(line, have) for line, have in zip(lines, ask(lines)) if have != manual(line)]
for line, have in wrong[:8]:
    print("FAIL %r: %r, should be %r" % (line, have, manual(line)))
failed += len(wrong)
if failed:
    print("%d failed, seed %d" % (failed, seed))
    sys.exit(1)
print("ok   %d lines by hand and %d by chance (seed %d), 0 failed" % (len(CASES), len(lines), seed))
