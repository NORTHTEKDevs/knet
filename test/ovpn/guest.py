# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Runs in the test machine. The first line on standard input is JSON: files to
write and servers to start. After that one JSON command a line; every answer is
one JSON line. It also answers packets on UDP port 7000 of every address."""
import glob, hashlib, json, os, select, signal, socket, subprocess, sys, threading, time

work = "/root/t"
up = "Initialization Sequence Completed"
servers, seen = {}, {"good": 0, "bad": 0}


def ears():
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.bind(("0.0.0.0", 7000))
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::", 7000))
    for s in (s4, s6):
        s.setsockopt(socket.SOL_SOCKET, 33, 4 << 20)  # SO_RCVBUFFORCE
    return [s4, s6]


def echo(ears):
    """E seq4 digest8 data: checked, and sent back turned around. B count2 size2:
    that many packets of its own. Q: how many were good and bad."""
    while True:
        for s in select.select(ears, [], [])[0]:
            d, a = s.recvfrom(65536)
            kind = d[:1]
            if kind == b"E" and len(d) >= 13:
                body = d[13:]
                if hashlib.sha256(body).digest()[:8] == d[5:13]:
                    seen["good"] += 1
                else:
                    seen["bad"] += 1
                body = body[::-1]
                s.sendto(b"e" + d[1:5] + hashlib.sha256(body).digest()[:8] + body, a)
            elif kind == b"B" and len(d) == 5:
                n, size = int.from_bytes(d[1:3], "big"), int.from_bytes(d[3:5], "big")
                for i in range(n):
                    body = os.urandom(size - 13)
                    s.sendto(b"b" + i.to_bytes(4, "big") + hashlib.sha256(body).digest()[:8] + body, a)
                    if i % 16 == 15:
                        time.sleep(0.004)
            elif kind == b"Q":
                s.sendto(b"q" + seen["good"].to_bytes(4, "big") + seen["bad"].to_bytes(4, "big"), a)
            else:
                s.sendto(d, a)


def start(name):
    log = open("%s/%s.log" % (work, name), "ab")
    servers[name] = subprocess.Popen(["openvpn", "--cd", work, "--config", name + ".conf"], stdin=subprocess.DEVNULL, stdout=log, stderr=log)


def log(name):
    with open("%s/%s.log" % (work, name), "rb") as f:
        return f.read().decode(errors="replace")


def until(name, words, limit, skip=0):
    """one of these words is in the log"""
    end = time.time() + limit
    while time.time() < end:
        l = log(name)[skip:]
        if any(w in l for w in words):
            return True
        time.sleep(0.05)
    return False


def main():
    plan = json.loads(sys.stdin.readline())
    time.clock_settime(time.CLOCK_REALTIME, plan["time"])  # the machine slept
    os.makedirs(work, exist_ok=True)
    os.chdir(work)
    for name, text in plan["files"].items():
        with open(name, "w") as f:
            f.write(text)
        os.chmod(name, 0o700 if name.endswith(".sh") else 0o600)
    made = {}
    for name, args in plan["make"]:
        r = subprocess.run(["openvpn"] + args + [name], capture_output=True, text=True)
        if r.returncode:
            made["error"] = name + ": " + r.stdout + r.stderr
        else:
            with open(name) as f:
                made[name] = f.read()
    for name in plan["servers"]:
        start(name)
    threading.Thread(target=echo, args=(ears(),), daemon=True).start()
    late = [n for n in plan["servers"] if not until(n, [up], 120)]
    print(json.dumps({"made": made, "late": {n: log(n)[-1500:] for n in late}}), flush=True)
    for line in sys.stdin:
        c = json.loads(line)
        do, name = c["do"], c.get("name")
        if do == "log":
            a = log(name)
        elif do == "until":
            a = until(name, c["words"], c.get("limit", 5))
        elif do == "stop":
            servers[name].send_signal(getattr(signal, c.get("how", "SIGTERM")))
            servers[name].wait(20)
            a = True
        elif do == "start":
            n = len(log(name))
            start(name)
            a = until(name, [up], 60, n)
        elif do == "seen":
            a = seen
        elif do == "memory":
            a = subprocess.run("free -m; ps -eo rss,comm --sort -rss | head -8; uptime", shell=True, capture_output=True, text=True).stdout
        print(json.dumps(a), flush=True)
    for p in servers.values():
        p.kill()


main()
