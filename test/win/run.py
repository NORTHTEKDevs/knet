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

# Which session a process runs in. The proxy serves its own session and Windows' services (session 0).
# Asked twice: as this test runs, and with an ordinary user's rights, where Windows' own processes
# cannot be opened and the list of processes has to say it.
import ctypes
import ctypes.wintypes as w

k32, adv, wts = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("wtsapi32")


def session_of(pid):
    s = w.DWORD()
    return s.value if k32.ProcessIdToSessionId(pid, ctypes.byref(s)) else None


def process_named(name):
    class Row(ctypes.Structure):
        _fields_ = [("session", w.DWORD), ("pid", w.DWORD), ("name", w.LPWSTR), ("sid", ctypes.c_void_p)]
    rows, n = ctypes.POINTER(Row)(), w.DWORD()
    if not wts.WTSEnumerateProcessesW(None, 0, 1, ctypes.byref(rows), ctypes.byref(n)):
        return 0
    found = [rows[i].pid for i in range(n.value) if (rows[i].name or "").lower() == name and rows[i].session == 0]
    wts.WTSFreeMemory(rows)
    return found[0] if found else 0


def as_ordinary_user(line, limit=20):
    """Runs a command line with the rights an ordinary user's programs have. False when Windows cannot."""
    class Label(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("attributes", w.DWORD)]

    class Start(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("a", w.LPWSTR), ("b", w.LPWSTR), ("c", w.LPWSTR), ("d", w.DWORD * 7), ("flags", w.DWORD),
                    ("show", w.WORD), ("e", w.WORD), ("f", ctypes.c_void_p), ("i", w.HANDLE), ("o", w.HANDLE), ("err", w.HANDLE)]

    class Made(ctypes.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]
    level, token, medium = w.HANDLE(), w.HANDLE(), ctypes.c_void_p()
    # Safer level "normal user", then medium integrity
    if not adv.SaferCreateLevel(2, 0x20000, 1, ctypes.byref(level), None) or not adv.SaferComputeTokenFromLevel(level, None, ctypes.byref(token), 0, None):
        return False
    adv.ConvertStringSidToSidW("S-1-16-8192", ctypes.byref(medium))
    label = Label(medium, 0x20)
    adv.SetTokenInformation(token, 25, ctypes.byref(label), ctypes.sizeof(label) + 12)
    start, made = Start(), Made()
    start.cb = ctypes.sizeof(start)
    if not adv.CreateProcessAsUserW(token, None, ctypes.create_unicode_buffer(line), None, None, False, 0x08000000, None, None, ctypes.byref(start), ctypes.byref(made)):
        return False
    k32.WaitForSingleObject(made.process, limit * 1000)
    return True


mine, services = session_of(os.getpid()), process_named("services.exe")
asked = ["session", str(os.getpid()), "4", str(services), "999999999"]
want = [str(mine), str(mine), "0", "0", "-2"]
check("a process's session: this one, its own kind, Windows itself, a service, none", run(*asked).split() == want and mine is not None and services != 0, run(*asked))
told = os.path.join(here, "session.txt")
if os.path.exists(told):
    os.remove(told)
if as_ordinary_user('cmd.exe /c ""%s" %s > "%s""' % (exe, " ".join(asked), told)):
    with open(told) as f:
        got = f.read().split()
    os.remove(told)
    check("the same with an ordinary user's rights, which may not open Windows' own processes", got == want, " ".join(got))
else:
    check("the same with an ordinary user's rights", False, "Windows could not start a program that way")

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
