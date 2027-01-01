# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Checks the dry run lists (winnet.exe plan). Reads Windows' state out of the
PLAN lines, step by step, and fails when an order could leak or strand.

    python check.py plan.txt [plan.expected.txt]
    python check.py plan.txt --update plan.expected.txt    write the expected file anew

plan.expected.txt is the plan made short, so that a change to it can be read: a list of firewall
filters stands in full once, at its first place in a scenario with no number in its name, and as a
count and a hash everywhere else. The rules below read the full plan; only the comparison with the
expected file is made on the short form.
"""
import hashlib
import re
import sys

KNET = "4660"  # the dry run's adapter LUID
# the user's knet.exe, not the copy in Program Files the helper runs from
PROGRAM = r"C:\Users\owner\AppData\Local\Programs\knet\knet.exe"
LAYERS = ["connect4", "accept4", "connect6", "accept6"]
bad = []


class State:
    def __init__(self):
        self.engine = False
        self.filters, self.pending = [], None
        self.adapter = self.pump = False
        self.addresses, self.routes, self.dns = set(), set(), set()

    def left(self):
        return [n for n, v in [("engine", self.engine), ("filters", self.filters), ("adapter", self.adapter),
                               ("pump", self.pump), ("addresses", self.addresses), ("routes", self.routes),
                               ("dns", self.dns)] if v]

    def touched(self):
        """Anything that can send the PC's traffic somewhere new."""
        return self.adapter or self.dns or self.routes or any(a[0] == KNET for a in self.addresses)

    def apply(self, call):
        word = call.split()[0]
        if word == "FwpmEngineOpen0":
            self.engine = True
        elif word == "FwpmTransactionBegin0":
            self.pending = list(self.filters)
        elif word == "FwpmTransactionAbort0":
            self.pending = None
        elif word == "FwpmTransactionCommit0":
            self.filters, self.pending = self.pending, None
        elif word == "FwpmFilterDeleteById0":
            self.pending = []
        elif word == "FwpmFilterAdd0":
            self.pending.append(call.split(" ", 1)[1])
        elif word == "FwpmEngineClose0":
            self.engine, self.filters, self.pending = False, [], None
        elif word == "WintunCreateAdapter":
            self.adapter = True
        elif word == "WintunCloseAdapter":
            self.adapter = False
        elif word.endswith("UnicastIpAddressEntry"):
            key = re.search(r"luid=(\d+) addr=([^/ ]+)", call).groups()
            (self.addresses.add if word.startswith("Create") else self.addresses.discard)(key)
        elif word.endswith("IpForwardEntry2"):
            key = re.search(r"luid=(\d+) to=(\S+)", call).groups()
            (self.routes.add if word.startswith("Create") else self.routes.discard)(key)
        elif word == "SetInterfaceDnsSettings":
            v6 = "ipv6=true" in call
            (self.dns.discard if call.endswith("servers=none") else self.dns.add)(v6)
        elif word == "CreateProcessW" and " pump " in call:
            self.pump = True
        elif word == "TerminateProcess":
            self.pump = False


def scenarios(lines):
    name, body = None, []
    for line in lines:
        if line.startswith("== "):
            if name:
                yield name, body
            name, body = line[3:], []
        elif name:
            body.append(line)
    if name:
        yield name, body


def short(lines):
    """The plan with each run of FwpmFilterAdd0 lines as one line "FILTERS n=.. sha=..", and each
    different run of a scenario without a number in its name written out the first time."""
    out, run, listed, name = [], [], set(), ""
    for line in lines + [None]:
        if line is not None and line.startswith("PLAN FwpmFilterAdd0 "):
            run.append(line)
            continue
        if run:
            mark = "FILTERS n=%d sha=%s" % (len(run), hashlib.sha256("\n".join(run).encode("utf-8")).hexdigest()[:16])
            if not re.search(r"\d", name) and mark not in listed:
                listed.add(mark)
                out += [mark + ", in full:"] + run
            else:
                out.append(mark)
            run = []
        if line is not None:
            out.append(line)
            if line.startswith("== "):
                name = line[3:]
    return out


def need(ok, where, what):
    if not ok:
        bad.append(f"{where}: {what}")


def block_complete(filters, kill, lan, adapter, where):
    for layer in LAYERS:
        here = [f for f in filters if f.startswith(layer + " ")]
        dns = [f for f in here if " BLOCK w=12 " in f and "rport=53 rport=853" in f and "proto=17 proto=6" in f]
        need(dns, where, f"no DNS block at {layer}")
        need(any(" permit w=15 " in f and f.endswith("app=" + PROGRAM) for f in here), where, f"the user's knet.exe not allowed at {layer}")
        need(any(" permit w=15 " in f and f.endswith(" loopback") for f in here), where, f"loopback not allowed at {layer}")
        everything = [f for f in here if f.endswith("BLOCK w=2 'knet block everything'")]
        need(bool(everything) == kill, where, f"block-everything at {layer} should be {kill}")
        v6 = layer.endswith("6")
        if kill:
            ports = "lport=546 rport=547" if v6 else "lport=68 rport=67"
            need(any(ports in f and "permit w=10" in f for f in here), where, f"DHCP not allowed at {layer}")
            need(any("proto=58 lport=133" in f for f in here) == v6, where, f"neighbour discovery wrong at {layer}")
        need(any("local network" in f for f in here) == (kill and lan), where, f"local network wrong at {layer}")
        if adapter:
            need(any(f.endswith("permit w=13 'knet adapter' adapter") for f in here), where, f"adapter not allowed at {layer}")
        for f in here:
            weight = int(re.search(r"w=(\d+)", f).group(1))
            if " permit " in f and weight > 12:
                need(f.endswith(("app=" + PROGRAM, " loopback", "adapter")), where, "a permit above the DNS block: " + f)


def run(name, body):
    s = State()
    # Windows would not remove this one: it stays in our picture too
    stuck = any(x.startswith("PLAN DeleteIpForwardEntry2") and x.endswith("-> FAILED") for x in body) and (name.startswith("change-fail-") or name == "trial-over-undo-fails")
    kill = lan = True
    want = (True, True)
    failed = changing = False
    servers = []
    got, done = None, 0
    moved = []  # host routes of the real adapter made and removed during a change

    def end_of_word():
        if got:
            need(done == 1, f"{name} '{got}'", f"{done} 'done' answers instead of one")
        first_delete = moved.index("Delete") if "Delete" in moved else len(moved)
        need("Create" not in moved[first_delete:], f"{name} '{got}'", "an old route to the server went before the new one")

    for n, line in enumerate(body):
        where = f"{name} line {n + 1}"
        if line.startswith("GOT "):
            end_of_word()
            got, done, moved = line, 0, []
            changing = line.startswith("GOT up ") and s.adapter
        elif line.startswith("MARK "):
            changing = False
        if line.startswith("SAY done"):
            done += 1
        if line.startswith("GOT up ") and len(line.split()) == 8:
            w = line.split()
            servers = [] if w[2] == "local" else w[2].split(",")
            want = (w[4] == "1", w[5] == "1")
        if not line.startswith("PLAN "):
            continue
        call = line[5:]
        if call.endswith(" -> FAILED"):
            # a removal that fails during a change is best effort: the change goes on
            if not (changing and call.startswith(("Delete", "Terminate"))):
                failed = True
            continue
        if failed and name.startswith("fail-"):
            need(call.startswith(("Delete", "Terminate", "WintunCloseAdapter", "FwpmTransactionAbort0", "FwpmEngineClose0"))
                 or call.endswith("servers=none"), where, "a new step after a failure: " + call)
        if call.startswith("CreateIpForwardEntry2") and ("to=0.0.0.0/0" in call or "to=::/0" in call):
            need(s.pump, where, "default route before the packet process")
            need(len(s.dns) == 2, where, "default route before DNS")
            hosts = {r[1].split("/")[0] for r in s.routes if r[0] != KNET}
            need(set(servers) <= hosts, where, "default route before the route to the server")
        if call.startswith("FwpmFilterDeleteById0"):
            need(s.pending is not None, where, "a filter removed outside a transaction")
        if changing:
            need(not call.startswith(("FwpmEngineClose0", "WintunCloseAdapter", "DeleteIpForwardEntry2 luid=4660"))
                 and not call.endswith("servers=none"), where, "a change opens a gap: " + call)
            m = re.match(r"(Create|Delete)IpForwardEntry2 luid=(\d+)", call)
            if m and m.group(2) != KNET:
                moved.append(m.group(1))
        s.apply(call)
        if call == "FwpmTransactionCommit0":
            kill, lan = want
        if s.touched() and not (stuck and call == "FwpmEngineClose0"):
            need(s.engine and s.filters, where, "network changed with no block in place: " + call)
        if s.filters and s.pending is None:
            block_complete(s.filters, kill, lan, False, where)
        if call.startswith("SetIpInterfaceEntry"):
            block_complete(s.filters, kill, lan, True, where)
    end_of_word()
    return s, failed


lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
seen = {}
NOTHING_LEFT = ("up-down", "up-down-no-kill-switch", "network-change", "pump-crash", "twice-and-bye", "lost-kill-restore",
                "lost-kill-called", "lost-kill-called-same", "lost-kill-called-down", "lost-signed-out",
                "lost-no-kill", "change-server", "change-no-way", "change-no-way-same-server", "local",
                "local-no-network-at-first", "remote-no-network-at-first", "trial-over", "trial-down", "trial-bye",
                "trial-lost", "trial-up-fails", "leftovers", "leftovers-down")
for name, body in scenarios(lines):
    if name.startswith("total-"):
        continue
    s, failed = run(name, body)
    seen[name] = body
    best_effort = False
    if name.startswith("change-fail-"):
        # the state right after the change, before the scenario tidies up
        hit = [x for x in body if x.endswith("-> FAILED")]
        best_effort = bool(hit) and hit[0].startswith(("PLAN Delete", "PLAN Terminate"))
        kept = ["routes"] if best_effort and "IpForwardEntry2" in hit[0] else []
        need(s.left() in ([], kept), name, f"left behind after down: {s.left()}")
        body = body[:body.index("MARK cleanup")]
        s, failed = run(name, body)
    says = [x for x in body if x.startswith("SAY ")]
    if name.startswith("fail-"):
        need(failed, name, "nothing failed")
        need(not s.left(), name, f"left behind: {s.left()}")
        need(len(says) >= 2 and says[-2].startswith("SAY state failed ") and says[-2].endswith("Everything is as it was before.")
             and says[-1].startswith("SAY done "), name, f"wrong answer: {says}")
        need(sum(x.endswith("-> FAILED") for x in body) == 1, name, "not exactly one failure")
    if name.startswith("change-fail-"):
        need(failed or best_effort, name, "nothing failed")
        need(s.engine and s.filters and s.adapter, name, f"a failed change opened something: {s.left()}")
        blocked = any(x.startswith("SAY state blocked ") for x in body[body.index("MARK change"):])
        need(says and (says[-1].startswith("SAY done ") or (best_effort or blocked) and says[-1] == "SAY done"), name, f"the failed change does not say why: {says[-1:]}")
    if name in NOTHING_LEFT:
        need(not s.left(), name, f"left behind: {s.left()}")

# every step of each kind of up, and of each change, has its failure run
totals = [m.groups() for m in (re.match(r"== total-(\d|change-\d) (\d+)", x) for x in lines) if m]
need(sorted(v for v, _ in totals) == ["0", "1", "2", "change-0", "change-1"], "count", f"totals: {totals}")
for v, total in totals:
    total = int(total)
    need(total > 20, "count", f"only {total} steps")
    prefix = "change-fail-" + v[-1] if v.startswith("change") else "fail-" + v
    need(all(f"{prefix}-at-{k}" in seen for k in range(1, total + 1)), "count", f"a step of {v} without a failure run")


def part(name, start, stop=None):
    body = seen[name]
    a = body.index(start)
    b = body.index(stop) if stop else len(body)
    return [x for x in body[a + 1:b]]


# down is the reverse of up, and the block goes last
down = [x for x in part("up-down", "MARK up-done") if x.startswith("PLAN ")]
order = ["DeleteIpForwardEntry2 luid=4660", "TerminateProcess", "SetInterfaceDnsSettings", "DeleteIpForwardEntry2 luid=101",
         "DeleteUnicastIpAddressEntry", "WintunCloseAdapter", "FwpmEngineClose0"]
at = [next((i for i, x in enumerate(down) if x[5:].startswith(o)), -1) for o in order]
need(-1 not in at and at == sorted(at), "down", f"wrong order {at}")
need(down[-1] == "PLAN FwpmEngineClose0", "down", "the block is not last")

# network change: nothing while it is the same, routes move, none is dropped
# while there is no network, and the block is never touched
need(not [x for x in part("network-change", "MARK same network", "MARK network 2") if x.startswith("PLAN")], "network", "changes without a change")
moved = part("network-change", "MARK network 2", "MARK no network")
need(sum("CreateIpForwardEntry2 luid=102" in x for x in moved) == 2 and sum("DeleteIpForwardEntry2 luid=101" in x for x in moved) == 2, "network", "routes did not move")
gone = part("network-change", "MARK no network", "MARK network 3")
need(not [x for x in gone if x.startswith("PLAN")], "network", "changed something with no network")
need(sum("state blocked" in x for x in gone) == 1, "network", "blocked not said once")
back = part("network-change", "MARK network 3", "MARK down")
need(sum("CreateIpForwardEntry2 luid=103" in x for x in back) == 2 and any("state up" in x for x in back), "network", "did not come back")
need(not [x for x in moved + gone + back if "Fwpm" in x], "network", "touched the block")

# pump crash: blocked, then a new one; the second and third wait
for n in (1, 2, 3):
    first = part("pump-crash", f"MARK crash {n}", f"MARK waited {n}")
    need(any("state blocked" in x for x in first), "pump", f"crash {n} not reported")
    need(any("CreateProcessW" in x for x in first) == (n == 1), "pump", f"crash {n}: wrong wait")
    need(not [x for x in first if "Fwpm" in x or "IpForward" in x], "pump", "touched the block or routes")
crashes = seen["pump-crash"]
need(sum("CreateProcessW" in x for x in crashes) == 4, "pump", "not started once per crash")

# generated addresses: on the real interface, never chosen by Windows, the same
# ones removed, dropped when the network changes
a = seen["addresses"]
made = [x for x in a if "CreateUnicast" in x]
need(made and all("skip_as_source=true" in x and KNET not in x for x in made), "addresses", "wrong kind of address")
s, _ = run("addresses", a)
need(not s.addresses, "addresses", "left behind")
dropped = part("addresses", "MARK network 2", "GOT addresses 2")
need(sum("DeleteUnicast" in x for x in dropped) == 3 and "SAY addresses " in dropped, "addresses", "not dropped on a new network")
s, _ = run("addresses-fail", seen["addresses-fail"])
need(not s.addresses, "addresses", "left behind after a failure")

# program gone with the kill switch on: the pump goes, the block and routes stay
lost = part("lost-kill-restore", "MARK lost", "MARK open")
need([x for x in lost if x.startswith("PLAN") and "DeleteUnicast" not in x] == ["PLAN TerminateProcess pump"], "lost", f"did more than stop the pump: {lost}")
opened = part("lost-kill-restore", "MARK open", "MARK restore")
need(opened[0].endswith(f"explorer.exe {PROGRAM} (not elevated)"), "lost", "open does not start the user's knet unelevated")
restored = [x for x in part("lost-kill-restore", "MARK restore") if x.startswith("PLAN")]
need(restored[-1] == "PLAN FwpmEngineClose0", "lost", "restore did not end with the block")
# the next knet comes to the helper that still blocks: the block stays through all of it
name = "lost-kill-called"
need([x for x in part(name, "MARK lost", "MARK waiting") if x.startswith("PLAN")] == ["PLAN TerminateProcess pump"], name, "did more than stop the pump")
for a, b, what in (("MARK waiting", "MARK bye", "while nobody was there"), ("MARK bye", "MARK called", "for one that only left again")):
    need(not [x for x in part(name, a, b) if x.startswith("PLAN")], name, "did something " + what)
came = [x for x in part(name, "MARK called", "MARK down") if x.startswith(("PLAN", "SAY"))]
need(sum("CreateProcessW" in x and " pump " in x for x in came) == 1, name, "the packet process was not started once")
need(not [x for x in came if x.startswith(("PLAN FwpmEngine", "PLAN Wintun", "PLAN SetEvent"))], name, "began anew instead of going on")
need(any(x.startswith("SAY state up ") for x in came) and "SAY done" in came, name, f"not up again: {came[-3:]}")
out = [x for x in part("lost-signed-out", "MARK waiting") if x.startswith("PLAN")]
need(out[0] == "PLAN WTSSendMessageW knet stopped" and out[-1] == "PLAN FwpmEngineClose0", "lost-signed-out", f"not undone in order: {out[:1]} {out[-1:]}")
again = [x for x in part("lost-kill-called-same", "MARK called", "MARK bye") if x.startswith("PLAN")]
need(sum("CreateProcessW" in x for x in again) == 1 and not [x for x in again if "IpForwardEntry2" in x], "lost-kill-called-same", "routes moved for the same server")
need(any("SetEvent knet-helper-quit" in x for x in seen["down-while-idle"]), "words", "down does not reach an older helper")
need(not [x for x in seen["bye-while-idle"] if x.startswith("PLAN")], "words", "bye from an idle helper changes something")
again = part("twice-and-bye", "MARK bad words", "MARK bye")
need(not [x for x in again if x.startswith("PLAN")], "words", "a refused word changed something")
need(not [x for x in lines if x.startswith("FAIL")], "asserts", "a check inside the program failed")

# a trial: the watching thread is there before the first change
for name, body in seen.items():
    for i, x in enumerate(body):
        if x.startswith("GOT up ") and x.endswith(" 1") and name in ("trial-over", "trial-keep", "trial-up-fails"):
            after = [y for y in body[i:] if y.startswith(("PLAN ", "WATCH on"))]
            need(after[0].startswith("WATCH on"), name, "a change before the watching thread")
            break
over = part("trial-over", "MARK over", "MARK after")
need("SAY trial over" in over and over.index("SAY trial over") > over.index("PLAN FwpmEngineClose0") and any(x.startswith("SAY state off The minute is over.") for x in over),
     "trial", "the end of the minute is told before everything is undone, or not at all")
need(all("SAY trial over" not in seen[n] for n in ("trial-keep", "trial-down", "trial-bye", "trial-lost")), "trial", "a stopped trial ran out")
need(all("SAY trial 0" in seen[n] for n in ("trial-keep", "trial-down", "trial-bye")), "trial", "'trial 0' not said")

# a local way out has no route to a server
need(not [x for n in ("local", "local-no-network-at-first") for x in seen[n] if "IpForwardEntry2 luid=10" in x], "local", "a host route")

# what a killed helper left on the real adapter is removed before anything new
before = part("leftovers", "MARK start", "MARK up")
need(any(x == "PLAN DeleteUnicastIpAddressEntry luid=101 addr=2001:db8:1:1::99" for x in before), "leftovers", "old address stays")
up = [x for x in part("leftovers", "MARK up", "MARK down") if "IpForwardEntry2 luid=101" in x]
need(len(up) == 3 and all(x.startswith("PLAN Delete") for x in up[:2]) and up[2].startswith("PLAN Create"), "leftovers", f"old routes: {up}")
need(any(x.startswith("PLAN DeleteIpForwardEntry2 luid=101 to=203.0.113.200/32") for x in seen["leftovers-down"]), "leftovers", "down leaves the old route")
need(not [x for x in seen["no-program"] if x.startswith("PLAN")], "words", "changed something without knowing the program")

if len(sys.argv) > 3 and sys.argv[2] == "--update":
    if bad:
        print("plan.expected.txt is not written: the plan breaks a rule")
    else:
        with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(short(lines)) + "\n")
        print("written:", sys.argv[3])
elif len(sys.argv) > 2:
    want = open(sys.argv[2], encoding="utf-8").read().splitlines()
    got = short(lines)
    if got != want:
        import difflib
        for d in list(difflib.unified_diff(want, got, "expected", "now", n=2, lineterm=""))[:40]:
            print(d)
    need(got == want, "expected", "the lists differ from plan.expected.txt")

for b in bad[:20]:
    print("FAIL", b)
print(f"{len(seen)} scenarios, {sum(x.startswith('PLAN ') for x in lines)} planned calls, {len(bad)} problems")
sys.exit(1 if bad else 0)
