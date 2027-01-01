# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The Windows test machine: a real Windows (Microsoft's evaluation copy of Server 2025, the same
# generation as Windows 11 24H2/25H2) in QEMU, in software, hidden, without administrator rights on
# this PC. What needs administrator rights is tried in there and nowhere else.
#
#   python -I winvm.py prepare      first start of the evaluation disk, unattended (once, long)
#   python -I winvm.py up [--fresh] a machine from the prepared disk, resumed from memory in seconds
#   python -I winvm.py sys <script> run PowerShell with the system's rights
#   python -I winvm.py owner <script> run PowerShell as the user, without administrator rights
#   python -I winvm.py screen <file.png>
#   python -I winvm.py down
#
# Everything that crosses the machine's network card is recorded in wire.pcap (see wire.py): that
# recording, not the programs inside, says whether something left outside the tunnel.
import base64, importlib.util, json, os, re, secrets, shutil, socket, struct, subprocess, sys, threading, time, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("winfetch", os.path.join(HERE, "fetch.py"))
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)
sys.path.append(os.path.join(HERE, ".."))
import beside

HOME = os.environ.get("WINVM_HOME") or fetch.HOME
FW = fetch.FW
QEMU = os.path.join(fetch.base.QEMU, "root", "bin", "qemu-system-x86_64w.exe")
IMG = os.path.join(fetch.base.QEMU, "root", "bin", "qemu-img.exe")
# Microsoft's evaluation disk of Server 2025; it is downloaded by hand (see test/README.md)
BASE = os.environ.get("KNET_WINVM_IMAGE") or os.path.join(fetch.HOME, "server2025.vhdx")
READY = os.path.join(HOME, "ready.qcow2")
RUN = os.path.join(HOME, "run.qcow2")
STATE = os.path.join(HOME, "state.json")
WIRE = os.path.join(HOME, "wire.pcap")
MEMORY = os.environ.get("WINVM_MEMORY", "2560")
CPUS = os.environ.get("WINVM_CPUS", "4")
CPU = os.environ.get("WINVM_CPU", "max")
HIDDEN = 0x08000000
DETACHED = 0x00000008 | 0x00000200 | 0x01000000


def quiet(args, **kw):
    return subprocess.run(args, capture_output=True, creationflags=HIDDEN, **kw)


def must(args):
    r = quiet(args)
    if r.returncode:
        sys.exit(" ".join(args[:3]) + ": " + (r.stderr or r.stdout).decode(errors="replace"))


def free_ports(n):
    return [beside.free_port() for _ in range(n)]


def load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except OSError:
        return None


def alive(pid):
    out = quiet(["tasklist", "/FI", "PID eq %d" % pid, "/NH", "/FO", "CSV"], text=True).stdout
    return "qemu-system-x86_64w" in out


class Qmp:
    """QEMU's own control channel."""

    def __init__(self, port):
        for again in range(40):         # it takes one visitor at a time
            try:
                self.s = socket.create_connection(("127.0.0.1", port), 10)
                break
            except ConnectionRefusedError:
                if again == 39:
                    raise
                time.sleep(0.25)
        self.f = self.s.makefile("r", encoding="utf-8")
        self.f.readline()
        self("qmp_capabilities")

    def __call__(self, command, **args):
        self.s.sendall((json.dumps({"execute": command, "arguments": args}) + "\n").encode())
        while True:
            line = self.f.readline()
            if not line:
                raise ConnectionError("QEMU is gone")
            m = json.loads(line)
            if "return" in m:
                return m["return"]
            if "error" in m:
                raise RuntimeError(m["error"]["desc"])

    def close(self):
        self.f.close()
        self.s.close()

    def hmp(self, text):
        return self("human-monitor-command", **{"command-line": text})


class Line:
    """One serial port with agent.ps1 behind it."""

    def __init__(self, port):
        self.port, self.s, self.buf = port, None, b""
        self.n = secrets.randbelow(1 << 30) + 1

    def open(self):
        if self.s is None:
            self.s = socket.create_connection(("127.0.0.1", self.port), 10)
            self.buf = b""

    def close(self):
        if self.s:
            self.s.close()
            self.s = None

    def ask(self, script, limit=60):
        self.open()
        self.n += 1
        want = str(self.n).encode() + b" "
        self.s.sendall(b"\n" + want + base64.b64encode(script.encode()) + b"\n")
        end = time.time() + limit
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                if line.startswith(want):
                    return base64.b64decode(line[len(want):].strip()).decode("utf-8", "replace").strip()
            left = end - time.time()
            if left <= 0:
                raise TimeoutError("no answer within %d s to: %s" % (limit, script[:80]))
            self.s.settimeout(left)
            try:
                data = self.s.recv(65536)
            except socket.timeout:
                continue
            if not data:
                self.close()
                raise ConnectionError("the serial port closed")
            self.buf += data


class Machine:
    def __init__(self, state):
        self.state = state
        self.sys = Line(state["com1"])
        self.owner = Line(state["com2"])
        self._qmp = None

    @property
    def qmp(self):
        if self._qmp is None:
            self._qmp = Qmp(self.state["qmp"])
        return self._qmp

    def release(self):
        """QEMU takes one visitor at a time, and the thermostat wants to come in too."""
        if self._qmp is not None:
            self._qmp.close()
            self._qmp = None

    def ssh(self, command, limit=120):
        return quiet(["ssh"] + self._ssh("-p") + ["owner@127.0.0.1", command], text=True, timeout=limit)

    def _ssh(self, flag):
        return ["-i", os.path.join(HOME, "key"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.path.join(HOME, "known"),
                "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=20", "-o", "BatchMode=yes", flag, str(self.state["ssh"])]

    def put(self, local, remote, limit=600):
        r = quiet(["scp"] + self._ssh("-P") + ["-q", "-r", local, "owner@127.0.0.1:" + remote], text=True, timeout=limit)
        if r.returncode:
            raise RuntimeError("put %s: %s" % (local, r.stderr))

    def get(self, remote, local, limit=600):
        r = quiet(["scp"] + self._ssh("-P") + ["-q", "-r", "owner@127.0.0.1:" + remote, local], text=True, timeout=limit)
        if r.returncode:
            raise RuntimeError("get %s: %s" % (remote, r.stderr))

    def read(self, path, limit=60):
        """A small file, over the serial port."""
        out = self.sys.ask("[Convert]::ToBase64String([IO.File]::ReadAllBytes('%s'))" % path, limit)
        return base64.b64decode(re.sub(r"\s", "", out))

    def key(self, *names):
        """Presses keys together on the machine's own keyboard, e.g. key('alt', 'y')."""
        self.qmp("send-key", keys=[{"type": "qcode", "data": n} for n in names])
        self.release()

    def type(self, text):
        """Types that on the machine's keyboard, which is an American one."""
        others = {"\\": "backslash", ".": "dot", "-": "minus", " ": "spc", "/": "slash", ":": "S semicolon", "_": "S minus"}
        for c in text:
            name = others.get(c, ("S " if c.isupper() else "") + c.lower())
            self.key(*(["shift"] if name.startswith("S ") else []), name.removeprefix("S "))
            time.sleep(0.15)

    def move(self, x, y, wide, high):
        """The machine's own mouse to that point of a screen of that size."""
        self.qmp("input-send-event", events=[{"type": "abs", "data": {"axis": "x", "value": round(x * 32767 / (wide - 1))}},
                                             {"type": "abs", "data": {"axis": "y", "value": round(y * 32767 / (high - 1))}}])
        time.sleep(0.5)
        self.release()

    def button(self, name, times=1):
        for down in (True, False) * times:
            self.qmp("input-send-event", events=[{"type": "btn", "data": {"button": name, "down": down}}])
            time.sleep(0.2 if times == 1 else 0.05)
        self.release()

    def click(self, x, y, wide, high, times=1):
        """A click with the machine's own mouse, or two."""
        self.move(x, y, wide, high)
        self.button("left", times)

    def pixels(self):
        """The machine's own screen: width, height, three bytes for every pixel."""
        ppm = os.path.join(HOME, "screen.ppm")
        self.qmp("screendump", filename=ppm)
        self.release()
        for _ in range(50):
            if os.path.exists(ppm) and os.path.getsize(ppm) > 100:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        with open(ppm, "rb") as f:
            data = f.read()
        os.remove(ppm)
        m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        return int(m[1]), int(m[2]), data[m.end():]

    def screen(self, path):
        """The machine's own screen as a picture."""
        w, h, body = self.pixels()
        step = 2 if w > 1024 else 1
        rows = b"".join(b"\0" + b"".join(body[(y * w + x) * 3:(y * w + x) * 3 + 3] for x in range(0, w, step))
                        for y in range(0, h, step))
        w2, h2 = len(range(0, w, step)), len(range(0, h, step))

        def chunk(kind, d):
            return struct.pack(">I", len(d)) + kind + d + struct.pack(">I", zlib.crc32(kind + d))
        with open(path, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w2, h2, 8, 2, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))
        return w2, h2

    def link(self, on):
        """Pulls the network cable out, or puts it back."""
        self.qmp("set_link", name="net0", up=on)
        self.release()


def start(disk, extra=(), wire=True, name="run"):
    qmp, ssh, com1, com2 = free_ports(4)
    fetch.firmware()
    code = os.path.join(FW, "edk2-x86_64-code.fd")
    own_vars = os.path.join(HOME, name + ".vars.fd")
    if not os.path.exists(own_vars):
        ready = os.path.join(HOME, "ready.vars.fd")
        shutil.copy(ready if name == "run" and os.path.exists(ready) else os.path.join(FW, "edk2-i386-vars.fd"), own_vars)
    args = [QEMU, "-L", FW, "-name", "knet-windows", "-machine", "q35,smm=off,vmport=off", "-accel", "tcg,thread=multi,tb-size=512",
            "-cpu", CPU, "-smp", "%s,sockets=1,cores=%s,threads=1" % (CPUS, CPUS), "-m", MEMORY,
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + code,
            "-drive", "if=pflash,format=raw,unit=1,file=" + own_vars,
            "-drive", "if=none,id=disk,format=qcow2,cache=unsafe,aio=threads,discard=unmap,file=" + disk,
            "-device", "ide-hd,drive=disk,bus=ide.0,bootindex=0",
            "-netdev", "user,id=n,hostfwd=tcp:127.0.0.1:%d-:22" % ssh,
            "-device", "e1000e,netdev=n,id=net0,mac=52:54:00:4b:4e:54",
            "-device", "qemu-xhci,id=usb", "-device", "usb-tablet,bus=usb.0",
            "-vga", "std", "-display", "none", "-rtc", "base=utc,clock=host,driftfix=slew",
            "-serial", "tcp:127.0.0.1:%d,server=on,wait=off" % com1,
            "-serial", "tcp:127.0.0.1:%d,server=on,wait=off" % com2,
            "-qmp", "tcp:127.0.0.1:%d,server=on,wait=off" % qmp, "-monitor", "none"]
    if wire:
        if os.path.exists(WIRE):
            os.remove(WIRE)
        args += ["-object", "filter-dump,id=wire,netdev=n,maxlen=65535,file=" + WIRE]
    args += list(extra)
    with open(os.path.join(HOME, "qemu.log"), "w") as out:
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=out, creationflags=DETACHED, close_fds=True)
    st = {"pid": p.pid, "qmp": qmp, "ssh": ssh, "com1": com1, "com2": com2, "disk": disk, "started": time.time()}
    with open(STATE, "w") as f:
        json.dump(st, f)
    time.sleep(1.5)
    if p.poll() is not None:
        with open(os.path.join(HOME, "qemu.log")) as f:
            sys.exit("QEMU did not start: " + f.read())
    return Machine(st)


def current():
    st = load()
    if not st or not alive(st["pid"]):
        sys.exit("The Windows test machine is not running (winvm.py up).")
    return Machine(st)


def overlay(disk, base, kind):
    if os.path.exists(disk):
        os.remove(disk)
    must([IMG, "create", "-q", "-f", "qcow2", "-F", kind, "-b", base, disk])


def password():
    path = os.path.join(HOME, "password")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write("Kn1-" + secrets.token_hex(8))
    with open(path) as f:
        return f.read()


def seed():
    """The folder the machine sees as a USB stick at its first start."""
    d = os.path.join(HOME, "seed")
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(os.path.join(HERE, "guest"), d)
    key = os.path.join(HOME, "key")
    if not os.path.exists(key):
        quiet(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "knet-test", "-f", key])
    shutil.copy(key + ".pub", os.path.join(d, "key.pub"))
    x = os.path.join(d, "Unattend.xml")
    with open(x, encoding="utf-8") as f:
        text = f.read().replace("@PASSWORD@", password())
    with open(x, "w", encoding="utf-8", newline="\r\n") as f:
        f.write(text)
    shutil.copy(x, os.path.join(d, "Autounattend.xml"))
    return d


def first_boot():
    """Starts the evaluation disk for the first time. Returns while Windows sets itself up."""
    work = os.path.join(HOME, "work.qcow2")
    overlay(work, BASE, "vhdx")
    v = os.path.join(HOME, "work.vars.fd")
    if os.path.exists(v):
        os.remove(v)
    stick = ["-drive", "if=none,id=stick,format=raw,read-only=on,file.driver=vvfat,file.label=SEED,file.dir=" + seed(),
             "-device", "usb-storage,bus=usb.0,drive=stick,removable=on"]
    return start(work, stick, wire=False, name="work")


def stop(m, limit=120):
    """Lets Windows shut down; ends the process if it does not."""
    try:
        m.sys.ask("shutdown /s /t 0 /f", 20)
    except Exception:
        pass
    end = time.time() + limit
    while time.time() < end and alive(m.state["pid"]):
        time.sleep(1)
    if alive(m.state["pid"]):
        quiet(["taskkill", "/PID", str(m.state["pid"]), "/F"])
        return False
    return True


def keep_memory(m, path):
    """The stopped machine's memory in a file. QEMU on Windows cannot write one itself, so it sends."""
    s = socket.create_server(("127.0.0.1", 0))
    s.settimeout(60)

    def take():
        c, _ = s.accept()
        with c, open(path, "wb", buffering=0) as f:
            try:
                while data := c.recv(1 << 20):
                    f.write(data)
            except OSError:         # it does not say goodbye when it quits
                pass
    threading.Thread(target=take, daemon=True).start()
    m.qmp("migrate-set-parameters", **{"max-bandwidth": 1 << 33})
    m.qmp("migrate", uri="tcp:127.0.0.1:%d" % s.getsockname()[1])
    while (how := m.qmp("query-migrate")).get("status") not in ("completed", "failed"):
        time.sleep(0.25)
    if how["status"] == "failed":
        raise RuntimeError("the memory could not be saved: %s" % how)
    # all of it has arrived when nothing more comes: it keeps the line open
    size, calm = -1, 0
    while calm < 8:
        time.sleep(0.25)
        now = os.path.getsize(path)
        calm, size = calm + 1 if now == size else 0, now
    s.close()
    if size < how["ram"]["transferred"]:
        raise RuntimeError("the memory is not whole: %d of %d" % (size, how["ram"]["transferred"]))


def give_memory(m, path):
    port = free_ports(1)[0]
    m.qmp("migrate-incoming", uri="tcp:127.0.0.1:%d" % port)
    with socket.create_connection(("127.0.0.1", port), 20) as s, open(path, "rb") as f:
        s.settimeout(600)
        s.sendfile(f)
    for _ in range(3000):
        now = m.qmp("query-status")
        if now["status"] != "inmigrate":
            return now
        time.sleep(0.2)
    raise RuntimeError("the memory did not come back")


def top():
    """The newest layer of the prepared disk. 'keep' adds one; the ones below are never changed."""
    n = 0
    while os.path.exists(os.path.join(HOME, "ready.%d.qcow2" % (n + 1))):
        n += 1
    return os.path.join(HOME, "ready.%d.qcow2" % n) if n else READY


def up(fresh=False):
    """A new machine from the prepared one. With a saved memory state it is back in seconds."""
    st = load()
    if st and alive(st["pid"]):
        return Machine(st)
    overlay(RUN, top(), "qcow2")
    v = os.path.join(HOME, "run.vars.fd")
    if os.path.exists(v):
        os.remove(v)
    memory = os.path.join(HOME, "ready.memory")
    if fresh or not os.path.exists(memory):
        return start(RUN)
    m = start(RUN, ["-incoming", "defer"])
    if not give_memory(m, memory)["running"]:
        m.qmp("cont")
    m.release()
    return m


def alone(m):
    """Copies what is still only in Microsoft's file into the machine's own disk: QEMU keeps no
    memory while a .vhdx is part of it. After this the .vhdx is not needed any more."""
    if not any(n.get("drv") == "vhdx" for n in m.qmp("query-named-block-nodes")):
        return
    m.qmp("block-stream", **{"job-id": "alone", "device": "disk"})
    while job := m.qmp("query-block-jobs"):
        print("  own disk: %d of %d MB" % (job[0]["offset"] // 1000000, job[0]["len"] // 1000000), flush=True)
        time.sleep(10)
    if any(n.get("drv") == "vhdx" for n in m.qmp("query-named-block-nodes")):
        sys.exit("the disk still needs the .vhdx")


def save(m):
    """Keeps the running machine as the prepared one: disk and memory belong together."""
    memory = os.path.join(HOME, "ready.memory")
    m.sys.close()
    m.owner.close()
    m.qmp("stop")
    alone(m)
    keep_memory(m, memory)
    leave(m)


def keep(m):
    """The running machine, made by 'up', becomes the prepared one as it is now."""
    if m.state["disk"] != RUN:
        sys.exit("only for a machine made by up")
    memory, last = os.path.join(HOME, "ready.memory"), top()
    layer = os.path.join(HOME, "ready.%d.qcow2" % (1 if last == READY else int(last.split(".")[-2]) + 1))
    m.sys.close()
    m.owner.close()
    m.qmp("stop")
    keep_memory(m, memory + ".new")
    leave(m)
    os.replace(RUN, layer)
    os.replace(os.path.join(HOME, "run.vars.fd"), os.path.join(HOME, "ready.vars.fd"))
    os.replace(memory + ".new", memory)
    os.remove(STATE)


def leave(m):
    try:
        m.qmp("quit")
    except (ConnectionError, OSError):
        pass
    for _ in range(300):
        if not alive(m.state["pid"]):
            return
        time.sleep(0.1)
    sys.exit("QEMU does not end")


def greets(m, limit):
    """Waits for the machine's ssh server. Nothing is written to a serial port before: while
    the firmware starts, that would be somebody pressing keys."""
    end = time.time() + limit
    while time.time() < end and alive(m.state["pid"]):
        try:
            with socket.create_connection(("127.0.0.1", m.state["ssh"]), 10) as s:
                s.settimeout(15)
                if s.recv(64).startswith(b"SSH-"):
                    return True
        except OSError:
            pass
        time.sleep(5)
    return False


def answers(line, limit):
    """Waits until the machine's side of a serial port works."""
    end = time.time() + limit
    while time.time() < end:
        try:
            if line.ask("'ok'", 30) == "ok":
                return True
        except (OSError, TimeoutError):
            line.close()
            time.sleep(5)
    return False


def settle(m, limit=1800):
    """Waits until Windows has finished what it does after a start: three calm looks in a row."""
    calm, end, before = 0, time.time() + limit, None
    while calm < 3 and time.time() < end:
        time.sleep(15)
        s = m.qmp("query-blockstats")[0]["stats"]
        now = s["rd_bytes"] + s["wr_bytes"]
        load_now = m.sys.ask("[int](Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average", 120)
        busy = before is None or now - before > 12_000_000 or not load_now.isdigit() or int(load_now) > 35
        print("  %4.0f s: %3s %% busy, %d MB on the disk since the last look"
              % (time.time() - m.state["started"], load_now, (now - (before or now)) // 1000000), flush=True)
        calm, before = 0 if busy else calm + 1, now
    return calm >= 3


def prepare():
    """First start, unattended; then one start as it will be used, and its memory is kept."""
    work = os.path.join(HOME, "work.qcow2")
    st = load()
    if not os.path.exists(READY):
        m = Machine(st) if st and alive(st["pid"]) and st["disk"] == work else first_boot()
        print("first start, this is long ...", flush=True)
        if not greets(m, 3 * 3600) or not answers(m.sys, 900):
            sys.exit("Windows did not finish its first start; see winvm.py screen.")
        print("  signed in after %.0f s" % (time.time() - m.state["started"]), flush=True)
        if not answers(m.owner, 900):
            sys.exit("the user's side does not answer")
        settle(m)
        if not stop(m, 900):
            sys.exit("Windows did not shut down by itself; the disk is not used like that.")
        os.replace(os.path.join(HOME, "work.vars.fd"), os.path.join(HOME, "ready.vars.fd"))
        os.replace(work, READY)
        st = None
    m = Machine(st) if st and alive(st["pid"]) and st["disk"] == READY else start(READY, name="ready")
    if not greets(m, 3600) or not answers(m.sys, 900) or not answers(m.owner, 1800):
        sys.exit("the prepared machine does not answer")
    print("second start: answers after %.0f s" % (time.time() - m.state["started"]), flush=True)
    settle(m)
    save(m)
    print("memory kept, %d MB" % (os.path.getsize(os.path.join(HOME, "ready.memory")) // 1000000), flush=True)


def down():
    st = load()
    if st and alive(st["pid"]):
        quiet(["taskkill", "/PID", str(st["pid"]), "/F"])
    for f in (STATE, RUN):
        for _ in range(20):
            try:
                os.remove(f)
                break
            except FileNotFoundError:
                break
            except PermissionError:
                time.sleep(0.5)


if __name__ == "__main__":
    what, rest = sys.argv[1], sys.argv[2:]
    if what == "prepare":
        prepare()
    elif what == "first":
        m = first_boot()
        print("started, process", m.state["pid"])
    elif what == "up":
        t = time.time()
        m = up("--fresh" in rest)
        m.sys.ask("'ok'", 600)
        print("up after %.0f s" % (time.time() - t))
    elif what == "down":
        down()
    elif what == "save":        # prepare's last step, for a prepared machine that runs
        save(current())
        print("memory kept, %d MB" % (os.path.getsize(os.path.join(HOME, "ready.memory")) // 1000000), flush=True)
    elif what == "keep":        # the running machine, changed by hand, is the prepared one from now on
        keep(current())
    elif what in ("sys", "owner"):
        print(getattr(current(), what).ask(" ".join(rest), 300))
    elif what == "screen":
        print("%d x %d" % current().screen(rest[0]))
    elif what == "put":
        current().put(rest[0], rest[1])
    elif what == "status":
        m = current()
        print(m.qmp("query-status"), "for %.0f s" % (time.time() - m.state["started"]))
