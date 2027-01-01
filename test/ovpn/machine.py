# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A Linux machine with Debian's openvpn: QEMU in software, no rights, no
window, only 127.0.0.1. It works on its own copy of the disk that linux/vm made
(.tools/vm-ovpn), so the other tests keep theirs. The first run installs
openvpn, starts the machine and saves it as it stands (memory and disk); every
later run goes on from there and needs seconds instead of a start.

python -P -E machine.py prepare        does that first part alone"""
import importlib.util, json, os, socket, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
tools = os.environ.get("KNET_TOOLS") or os.path.join(here, "..", "..", ".tools")
sys.path.append(os.path.join(here, ".."))
import beside


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


vm = module("vm", os.path.join(here, "..", "..", "linux", "vm", "vm.py"))
first = vm.READY  # the disk linux/vm prepares
home = os.path.join(tools, "vm-ovpn")
ready = os.path.join(home, "ready.qcow2")  # the disk of the saved machine
asleep = os.path.join(home, "ready.ram")  # its memory
vm.VM, vm.KEY = home, os.path.join(home, "key")


def free_port(kind):
    return beside.free_port(kind=kind)


class Machine:
    def __init__(self, udp=(), tcp=(), disk=None):
        """udp, tcp: ports in the machine; .udp and .tcp say where they are here.
        disk: start on this one from the beginning, not from the saved state"""
        self.disk = disk or os.path.join(home, "run-%d.qcow2" % os.getpid())
        if not disk:
            vm.overlay(self.disk, ready)
        self.control = free_port(socket.SOCK_STREAM)
        wake = free_port(socket.SOCK_STREAM)
        self.port = free_port(socket.SOCK_STREAM)
        self.udp = {p: free_port(socket.SOCK_DGRAM) for p in udp}
        self.tcp = {p: free_port(socket.SOCK_STREAM) for p in tcp}
        ways = ["hostfwd=tcp:127.0.0.1:%d-:22" % self.port]
        ways += ["hostfwd=udp:127.0.0.1:%d-:%d" % (h, g) for g, h in self.udp.items()]
        ways += ["hostfwd=tcp:127.0.0.1:%d-:%d" % (h, g) for g, h in self.tcp.items()]
        self.log = open(os.path.join(home, "qemu.log"), "w")
        self.p = subprocess.Popen(
            [vm.QEMU, "-L", vm.SHARE, "-accel", "tcg,thread=multi,tb-size=128", "-cpu", "max", "-smp", "4", "-m", "640",
             "-display", "none", "-monitor", "none", "-serial", "file:" + os.path.join(home, "console.log"),
             "-drive", "file=%s,if=virtio,cache=unsafe" % self.disk, "-netdev", ",".join(["user,id=n"] + ways),
             "-device", "virtio-net-pci,netdev=n", "-device", "virtio-rng-pci",
             "-qmp", "tcp:127.0.0.1:%d,server=on,wait=off" % self.control] + ([] if disk else ["-incoming", "tcp:127.0.0.1:%d" % wake]),
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log, creationflags=vm.HIDDEN)
        if not disk:
            with self.join(wake) as s, open(asleep, "rb") as f:
                s.sendfile(f)
            # it was stopped when it was saved, and is so again
            while self.monitor(("query-status", {}))["status"] == "inmigrate":
                time.sleep(0.05)
            self.monitor(("cont", {}))

    def join(self, port):
        """a connection to QEMU, which needs a moment to be there"""
        end = time.time() + 60
        while True:
            try:
                return socket.create_connection(("127.0.0.1", port), 60)
            except OSError:
                if self.p.poll() is not None or time.time() > end:
                    raise RuntimeError("the machine did not start: " + os.path.join(home, "qemu.log"))
                time.sleep(0.1)

    def monitor(self, *commands):
        """QEMU's own control: runs the commands, gives the last answer"""
        with self.join(self.control) as s:
            f = s.makefile("rw")
            f.readline()
            for c, args in (("qmp_capabilities", {}),) + commands:
                f.write(json.dumps({"execute": c, "arguments": args}) + "\n")
                f.flush()
                while "event" in (a := json.loads(f.readline())):
                    pass
                if "error" in a:
                    raise RuntimeError("%s: %s" % (c, a["error"]))
            return a["return"]

    def save(self):
        """stops the machine and writes its memory next to its disk"""
        with socket.create_server(("127.0.0.1", 0)) as door:
            door.settimeout(60)
            self.monitor(("stop", {}), ("migrate", {"uri": "tcp:127.0.0.1:%d" % door.getsockname()[1]}))
            with door.accept()[0] as s, open(asleep + ".new", "wb") as f:
                # QEMU keeps the connection when it has said everything
                s.settimeout(2)
                while True:
                    try:
                        d = s.recv(1 << 20)
                    except TimeoutError:
                        a = self.monitor(("query-migrate", {}))
                        if a["status"] == "completed":
                            break
                        if a["status"] in ("failed", "cancelled"):
                            raise RuntimeError("the machine could not be saved: %s" % a)
                        continue
                    if not d:
                        raise RuntimeError("the machine ended while it was saved")
                    f.write(d)
        self.monitor(("quit", {}))
        self.p.wait(30)

    def wait(self, limit=150):
        end = time.time() + limit
        while time.time() < end:
            if self.p.poll() is not None:
                raise RuntimeError("the machine stopped: " + os.path.join(home, "qemu.log"))
            try:
                if vm.ssh(self.port, "true", capture_output=True, timeout=20).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.5)
        raise RuntimeError("the machine did not answer: " + os.path.join(home, "console.log"))

    def shell(self, command):
        """a program in the machine with pipes to it"""
        return subprocess.Popen(vm.ssh_args("ssh", self.port) + ["root@127.0.0.1", command], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=vm.HIDDEN)

    def off(self, clean=False):
        if clean and self.p.poll() is None:
            vm.ssh(self.port, "poweroff", capture_output=True, timeout=30)
            try:
                self.p.wait(120)
            except subprocess.TimeoutExpired:
                pass
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait(20)
        self.log.close()
        if os.path.basename(self.disk).startswith("run-"):
            for _ in range(20):
                try:
                    os.remove(self.disk)
                    break
                except FileNotFoundError:
                    break
                except PermissionError:
                    time.sleep(0.2)


def prepare():
    if os.path.exists(ready) and os.path.exists(asleep):
        return
    if not os.path.exists(first):
        sys.exit("There is no test machine yet. Run linux/vm/up.sh and linux/vm/down.sh once.")
    print("     making the machine with the openvpn server, once; that takes some minutes", flush=True)
    os.makedirs(home, exist_ok=True)
    for n in ("key", "key.pub"):
        with open(os.path.join(os.path.dirname(first), n), "rb") as f, open(os.path.join(home, n), "wb") as g:
            g.write(f.read())
    work = os.path.join(home, "work.qcow2")
    if os.path.exists(ready):
        os.replace(ready, work)
    if not os.path.exists(work):
        r = vm.quiet([vm.IMG, "convert", "-O", "qcow2", first, work + ".new"])
        if r.returncode:
            sys.exit(r.stderr.decode(errors="replace"))
        os.replace(work + ".new", work)
    m = Machine(disk=work)
    try:
        m.wait(2400)
        # apt takes the package from Debian over https and checks its signature and hash
        r = vm.ssh(m.port, """set -e
if grep -rhoE 'http://[^ ]+' /etc/apt/sources.list.d /etc/apt/mirrors /etc/apt/sources.list 2>/dev/null; then echo 'a source without https'; exit 1; fi
if ! command -v openvpn >/dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openvpn >/dev/null
    apt-get clean
fi
systemctl is-system-running --wait >/dev/null || true
systemctl disable --quiet openvpn.service 2>/dev/null || true
for u in $(systemctl list-units --type=timer --plain --no-legend | cut -d' ' -f1) cron.service unattended-upgrades.service; do systemctl stop $u 2>/dev/null || true; done
dpkg-query -W -f '${Package} ${Version}\\n' openvpn
modprobe tun
openvpn --version >/dev/null
python3 -c 'import base64, glob, hashlib, json, select, signal, socket, subprocess, threading'
sync""", capture_output=True, timeout=1500)
        print("     " + r.stdout.decode(errors="replace").strip(), r.stderr.decode(errors="replace").strip(), flush=True)
        if r.returncode:
            sys.exit("Installing openvpn in the test machine failed.")
        m.save()
    finally:
        m.off()
    os.replace(work, ready)
    os.replace(asleep + ".new", asleep)


if __name__ == "__main__" and sys.argv[1:] == ["prepare"]:
    prepare()
