# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Builds the win test, runs it, then the checks that need a second program."""
import os, shutil, socket, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
exe = os.path.join(here, "wintest.exe")
hidden = subprocess.CREATE_NO_WINDOW
bad = []


def check(name, ok, note=""):
    print(("ok   " if ok else "FAIL ") + name + (" " + note if note else ""), flush=True)
    if not ok:
        bad.append(name)


def run(*args, limit=60):
    r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=limit, creationflags=hidden)
    return r.stdout.strip()


for f in ("mem.kry", "win.kry"):
    shutil.copy(os.path.join(root, "src", f), os.path.join(here, "src", f))
subprocess.run([os.environ.get("KRYOS") or os.path.join(root, "kryos", "bin", "kryos.exe"), "build", ".", "-o", exe], cwd=here, check=True)

out = run()
print(out)
check("kryos part", out and "FAIL" not in out and "handles flat" in out)

out = run("tray")
print(out)
check("tray part", out and "FAIL" not in out and "menu marks" in out)

for family, host, via in ((socket.AF_INET, "127.0.0.1", "v4"), (socket.AF_INET6, "::1", "v6")):
    srv = socket.socket(family)
    srv.bind((host, 0))
    srv.listen()
    c = socket.socket(family)
    c.connect((host, srv.getsockname()[1]))
    a, _ = srv.accept()
    mine, theirs = c.getsockname()[1], srv.getsockname()[1]
    got = run("port", str(mine), str(theirs)).split()
    # A venv python is a launcher, so ask who we are from inside.
    check("port owner " + via, got[:2] == [str(os.getpid()), os.path.basename(sys._base_executable)], " ".join(got))
    got = run("port", str(mine), str((theirs % 60000) + 1)).split()
    check("wrong peer " + via, got[0] == "0", " ".join(got))
    for s in (a, c, srv):
        s.close()

tmp = os.path.join(here, "tmp")
shutil.rmtree(tmp, ignore_errors=True)
os.makedirs(tmp)
target = os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe")
check("shortcut made", run("shortcut", tmp, target) == "true")
lnk = os.path.join(tmp, "knet test.lnk")
ps = "$l=(New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $l.TargetPath; $l.Arguments; $l.IconLocation" % lnk
got = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, creationflags=hidden).stdout.split("\n")
check("shortcut reads back", [g.strip().lower() for g in got[:3]] == [target.lower(), '--background "two words"', target.lower() + ",0"], str(got[:3]))

ps = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $env:ProgramW6432; (New-Object -ComObject Shell.Application).Namespace('shell:Downloads').Self.Path"
want = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, encoding="utf-8", creationflags=hidden).stdout.split("\n")
got = subprocess.run([exe, "folders"], capture_output=True, encoding="utf-8", timeout=60, creationflags=hidden).stdout.strip().split("|")
check("folders of Windows", got == [want[0].strip(), want[1].strip(), ""] and os.path.isdir(got[1]), "" if got[1:2] == [want[1].strip()] else str(got))

shutil.rmtree(tmp, ignore_errors=True)
shutil.rmtree(exe + ".tmp", ignore_errors=True)
print("FAILED: " + ", ".join(bad) if bad else "all passed")
sys.exit(1 if bad else 0)
