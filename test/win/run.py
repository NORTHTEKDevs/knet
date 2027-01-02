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


def long(address):
    """An address as the 32 hex digits of its 16 bytes, IPv4 as ::ffff:a.b.c.d."""
    if ":" in address:
        return socket.inet_pton(socket.AF_INET6, address.split("%")[0]).hex()
    return (b"\0" * 10 + b"\xff\xff" + socket.inet_pton(socket.AF_INET, address)).hex()


def run(*args, limit=60):
    r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=limit, creationflags=hidden)
    return r.stdout.strip()


# win.kry keeps each Windows function it has looked up in a numbered slot. Two functions in one slot
# would call each other's address: each slot has one function, in all of knet.
import glob, re
slots = {}
for f in glob.glob(os.path.join(root, "src", "*.kry")):
    with open(f, encoding="utf-8") as fh:
        for kind, slot, rest in re.findall(r'\bwin_(fn|k|a|user|dpapi)\((\d+),([^\n]*)', fh.read()):
            names = re.findall(r'"([^"]*)"', rest)
            # win_fn(slot, dll, name): the name is the second text, or the only one when the dll is a value
            name = (names[1] if len(names) > 1 and names[0].lower().endswith(".dll") else names[0]) if names else "?"
            slots.setdefault(int(slot), set()).add(name)
twice = {s: sorted(n) for s, n in slots.items() if len(n) > 1}
check("each slot of the function table holds one Windows function", len(slots) > 100 and not twice and max(slots) < 256, "%d slots; twice: %s" % (len(slots), twice or "none"))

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


def filetime():
    """Now, as Windows counts: 100 nanoseconds since 1601."""
    return int((time.time() + 11644473600) * 10_000_000)


def my_start():
    t = (w.FILETIME * 4)()
    k32.GetProcessTimes(w.HANDLE(k32.GetCurrentProcess()), *(ctypes.byref(x) for x in t))
    return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime


def all_processes():
    """{process id: (session, started)} as Windows' own list of processes says it, for everybody's processes."""
    import struct
    nt, size = ctypes.WinDLL("ntdll"), 1 << 20
    while True:
        buf, ret = ctypes.create_string_buffer(size), w.ULONG(0)
        if nt.NtQuerySystemInformation(5, buf, w.ULONG(size), ctypes.byref(ret)) & 0xffffffff != 0xC0000004:
            break
        size = ret.value + 65536
    out, at = {}, 0
    while True:
        step = struct.unpack_from("<I", buf, at)[0]
        out[struct.unpack_from("<Q", buf, at + 0x50)[0]] = (struct.unpack_from("<I", buf, at + 0x64)[0], struct.unpack_from("<q", buf, at + 0x20)[0])
        if step == 0:
            return out
        at += step


# Who made a connection, and when. A process id is given to a new process after the old one has ended,
# so knet holds the time the socket was made against the time the process started.
for family, host, via in ((socket.AF_INET, "127.0.0.1", "v4"), (socket.AF_INET6, "::1", "v6")):
    srv = socket.socket(family)
    srv.bind((host, 0))
    srv.listen()
    before = filetime()
    c = socket.socket(family)
    c.connect((host, srv.getsockname()[1]))
    after = filetime()
    a, _ = srv.accept()
    near, far = c.getsockname()[:2], srv.getsockname()[:2]
    got = run("owner", long(near[0]), str(near[1]), long(far[0]), str(far[1])).split()
    check("who made a connection, and when " + via, len(got) == 2 and got[0] == str(os.getpid()) and before - 20_000_000 <= int(got[1]) <= after + 20_000_000,
          "%s, made %.1f s after the socket" % (got[:1], (int(got[1]) - before) / 1e7 if len(got) == 2 else 0))
    got = run("owner", long(near[0]), str(near[1]), long(far[0]), str((far[1] % 60000) + 1)).split()
    check("no such connection: nobody, and no time " + via, got == ["0", "0"], " ".join(got))
    other = "127.0.0.9" if family == socket.AF_INET else "::2"
    got = [run("owner", long(other), str(near[1]), long(far[0]), str(far[1])), run("owner", long(near[0]), str(near[1]), long(other), str(far[1]))]
    check("the right port numbers at another address are not this connection " + via, got == ["0 0", "0 0"], " | ".join(got))
    got = run("owner", "-", str(near[1]), "-", str(far[1])).split()
    check("without addresses the port numbers alone are taken " + via, got[:1] == [str(os.getpid())], " ".join(got))
    for s in (a, c, srv):
        s.close()

# Two connections with the same two port numbers: another program takes the listener's own port number
# as its own, from another loopback address. Then the listener's end and the caller's end have the same
# pair of numbers, and only the addresses tell whose is whose.
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen()
srv.settimeout(30)
port = srv.getsockname()[1]
caller = subprocess.Popen([sys.executable, "-c", "import os, socket, sys, time\ns = socket.socket()\ns.bind(('127.0.0.2', %d))\ns.connect(('127.0.0.1', %d))\nprint(os.getpid(), flush=True)\ntime.sleep(60)" % (port, port)],
                          stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, creationflags=hidden)
a, peer = srv.accept()
theirs = caller.stdout.readline().split()[0].decode()
got = [run("owner", long("127.0.0.2"), str(port), long("127.0.0.1"), str(port)).split()[0], run("owner", long("127.0.0.1"), str(port), long("127.0.0.2"), str(port)).split()[0]]
check("a caller with the listener's own port number, from another address: each end is its own program's",
      peer == ("127.0.0.2", port) and got == [theirs, str(os.getpid())] and theirs != str(os.getpid()), "caller %s, listener %s: %s" % (theirs, os.getpid(), got))
caller.kill()
caller.wait()
a.close()
srv.close()

# A program that connects to an IPv4 address with a socket for both kinds of address (many runtimes do):
# the listener sees a plain IPv4 caller, and it is found as such.
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen()
c = socket.socket(socket.AF_INET6)
c.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
c.connect(("::ffff:127.0.0.1", srv.getsockname()[1]))
a, peer = srv.accept()
got = run("owner", long(peer[0]), str(peer[1]), long("127.0.0.1"), str(srv.getsockname()[1])).split()
check("a caller with a socket for both kinds of address is found", got[:1] == [str(os.getpid())], "the listener sees %s: %s" % (peer, " ".join(got)))
for s in (a, c, srv):
    s.close()

mine, services = session_of(os.getpid()), process_named("services.exe")
listed = all_processes()

# A process that made a socket, gave it to another and ended: Windows names it as the owner for as long
# as the connection lives, and still tells its session and start. knet's proxy relies on that.
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen()
srv.settimeout(30)
told = os.path.join(here, "heir.txt")
begun = filetime()
subprocess.run([sys.executable, os.path.join(root, "test", "proxy", "heir.py"), "maker", str(srv.getsockname()[1]), "127.0.0.1:9", told], timeout=30, creationflags=hidden)
a, peer = srv.accept()
got = run("owner", long(peer[0]), str(peer[1]), long("127.0.0.1"), str(srv.getsockname()[1])).split()
maker = got[0] if len(got) == 2 else "0"
facts = run("facts", maker)
session, _, start = facts.partition(":")
check("a socket whose maker has ended: the maker is still named, with its session and start",
      int(maker) > 0 and int(maker) not in listed and session == str(mine) and begun - 20_000_000 <= int(start or 0) <= int(got[1]),
      "process %s (ended: %s), %s, socket made %.1f s after its start" % (maker, int(maker) not in all_processes(), facts, (int(got[1]) - int(start or 0)) / 1e7))
a.close()
srv.close()
end = time.time() + 20
while time.time() < end and run("facts", maker) != "-2:0":
    time.sleep(0.5)
check("and is gone once the connection is", run("facts", maker) == "-2:0", run("facts", maker))
if os.path.exists(told):
    os.remove(told)
asked = ["facts", str(os.getpid()), "4", str(services), "999999999"]
want = ["%d:%d" % (mine, my_start()), "0:%d" % listed[4][1], "0:%d" % listed[services][1], "-2:0"]
check("session and start of a process: this one, Windows itself, a service, none", run(*asked).split() == want and listed[4][1] > 0 and listed[services][1] > 0, run(*asked))
told = os.path.join(here, "facts.txt")
if os.path.exists(told):
    os.remove(told)
if as_ordinary_user('cmd.exe /c ""%s" %s > "%s""' % (exe, " ".join(asked), told)):
    with open(told) as f:
        got = f.read().split()
    os.remove(told)
    check("the same with an ordinary user's rights: the start of Windows' own processes is known too", got == want, " ".join(got))
else:
    check("the same with an ordinary user's rights", False, "Windows could not start a program that way")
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

# Processes outside any sign-in (session 0): which of them are Windows' services, and which run under our
# own account. knet's proxy serves those two kinds there and no other, so that somebody signed in from
# afar (over SSH) is not taken for a service.
def service_processes():
    """The ids of the processes that hold a running service, as the Service Control Manager lists them."""
    class Status(ctypes.Structure):
        _fields_ = [(n, w.DWORD) for n in ("type", "state", "controls", "exit", "specific", "checkpoint", "hint", "pid", "flags")]

    class Row(ctypes.Structure):
        _fields_ = [("name", w.LPWSTR), ("display", w.LPWSTR), ("status", Status)]
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenSCManagerW.restype = w.HANDLE
    scm = adv.OpenSCManagerW(None, None, 5)
    buf, need, n, resume, found = ctypes.create_string_buffer(262144), w.DWORD(), w.DWORD(), w.DWORD(0), set()
    while True:
        ok = adv.EnumServicesStatusExW(w.HANDLE(scm), 0, 0x30, 1, buf, len(buf), ctypes.byref(need), ctypes.byref(n), ctypes.byref(resume), None)
        more = ctypes.get_last_error() == 234
        rows = ctypes.cast(buf, ctypes.POINTER(Row))
        found.update(rows[i].status.pid for i in range(n.value))
        if ok or not more:
            break
    adv.CloseServiceHandle(w.HANDLE(scm))
    return found - {0}


holders = service_processes()
system_service = next((p for p in sorted(holders) if session_of(p) in (0, None) and p in listed and listed[p][0] == 0), 0)
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdin=subprocess.DEVNULL, creationflags=hidden)
asked = ["known", str(os.getpid()), str(child.pid), str(system_service), "4", str(services), "999999999"]
want = ["1:0", "1:0", "0:1", "0:0", "0:0", "0:0"]
got = run(*asked).split()
check("whose a process is and whether it is a service: this one, its child, a service of Windows, Windows itself, the keeper of services, none",
      got == want and len(holders) > 20 and system_service != 0 and services not in holders, "%s (a service: process %d; %d processes hold services)" % (" ".join(got), system_service, len(holders)))
told = os.path.join(here, "known.txt")
if os.path.exists(told):
    os.remove(told)
if as_ordinary_user('cmd.exe /c ""%s" %s > "%s""' % (exe, " ".join(asked), told)):
    with open(told) as f:
        got = f.read().split()
    os.remove(told)
    check("the same with an ordinary user's rights, also about a program of ours that has an administrator's", got == want, " ".join(got))
else:
    check("the same with an ordinary user's rights", False, "Windows could not start a program that way")
child.kill()
child.wait()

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
