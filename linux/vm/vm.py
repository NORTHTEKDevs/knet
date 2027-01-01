# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The Linux test machine: QEMU in software emulation, no administrator rights, no window.
# Used through up.sh, run.sh, put.sh and down.sh. Run with: python -I vm.py <up|run|put|down>
import json, os, socket, subprocess, sys, time

import importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fetch", os.path.join(HERE, "fetch.py"))
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)

VM = fetch.VM
BIN = os.path.join(fetch.QEMU, "root", "bin")
SHARE = os.path.join(fetch.QEMU, "root", "share")
QEMU = os.path.join(BIN, "qemu-system-x86_64w.exe")
IMG = os.path.join(BIN, "qemu-img.exe")
# The image to start from: VM_IMAGE picks another one, e.g. an Ubuntu cloud image.
BASE = os.environ.get("VM_IMAGE") or os.path.join(VM, fetch.IMAGE)
NAME = os.path.splitext(os.path.basename(BASE))[0]
READY = os.path.join(VM, NAME + "-ready.qcow2")
DISK = os.path.join(VM, "run.qcow2")
KEY = os.path.join(VM, "key")
STATE = os.path.join(VM, "state.json")
HIDDEN = 0x08000000  # CREATE_NO_WINDOW
DETACHED = 0x00000008 | 0x00000200 | 0x01000000  # detached, own group, outlives the shell


def quiet(args, **kw):
    return subprocess.run(args, capture_output=True, creationflags=HIDDEN, **kw)


def state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except OSError:
        return None


def alive(pid):
    out = quiet(["tasklist", "/FI", "PID eq %d" % pid, "/NH", "/FO", "CSV"], text=True).stdout
    return "qemu-system-x86_64w" in out


def ssh_args(tool, port):
    return [tool, "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.path.join(VM, "known_hosts"),
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
            "-P" if tool == "scp" else "-p", str(port)]


def ssh(port, command, **kw):
    if not kw.get("capture_output"):
        # Without explicit handles a child with no window writes into nowhere.
        kw.setdefault("stdin", subprocess.DEVNULL)
        kw.setdefault("stdout", sys.stdout)
        kw.setdefault("stderr", sys.stderr)
    return subprocess.run(ssh_args("ssh", port) + ["root@127.0.0.1", command], creationflags=HIDDEN, **kw)


def start(disk, extra):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    log = os.path.join(VM, "console.log")
    args = [QEMU, "-L", SHARE, "-accel", "tcg,thread=multi,tb-size=128", "-cpu", "max", "-smp", "4",
            "-m", "640", "-display", "none", "-monitor", "none", "-serial", "file:" + log,
            "-drive", "file=%s,if=virtio,cache=unsafe" % disk,
            "-netdev", "user,id=n,hostfwd=tcp:127.0.0.1:%d-:22" % port,
            "-device", "virtio-net-pci,netdev=n", "-device", "virtio-rng-pci"] + extra
    with open(os.path.join(VM, "qemu.log"), "w") as out:
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                             creationflags=DETACHED, close_fds=True)
    with open(STATE, "w") as f:
        json.dump({"pid": p.pid, "port": port}, f)
    return p, port


def wait_ssh(p, port, limit):
    end = time.time() + limit
    while time.time() < end:
        if p.poll() is not None:
            sys.exit("The test machine stopped. See " + os.path.join(VM, "qemu.log"))
        try:
            if ssh(port, "true", capture_output=True, timeout=20).returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(2)
    down()
    sys.exit("The test machine did not answer in %d seconds. See %s" % (limit, os.path.join(VM, "console.log")))


def overlay(disk, base, size=None):
    if os.path.exists(disk):
        os.remove(disk)
    r = quiet([IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, disk] + ([size] if size else []))
    if r.returncode:
        sys.exit(r.stderr.decode(errors="replace"))


def provision():
    """First use only: boot the cloud image once, let cloud-init add our key, then tidy it."""
    print("Preparing the test machine (once, a few minutes).")
    if not os.path.exists(KEY):
        quiet(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "knet-test", "-f", KEY])
    seed = os.path.join(VM, "seed")
    os.makedirs(seed, exist_ok=True)
    with open(KEY + ".pub") as f:
        pub = f.read().strip()
    with open(os.path.join(seed, "user-data"), "w", newline="\n") as f:
        f.write("#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n"
                "    ssh_authorized_keys:\n      - %s\n" % pub)
    with open(os.path.join(seed, "meta-data"), "w", newline="\n") as f:
        f.write("instance-id: knet-test\nlocal-hostname: knet-test\n")
    work = os.path.join(VM, NAME + "-work.qcow2")
    overlay(work, BASE, "8G")
    p, port = start(work, ["-drive", "file.driver=vvfat,file.dir=%s,file.label=cidata,format=raw,if=virtio,read-only=on" % seed])
    wait_ssh(p, port, 600)
    tidy = """set -e
cloud-init status --wait >/dev/null || true
touch /etc/cloud/cloud-init.disabled
sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/' /etc/default/grub
update-grub >/dev/null 2>&1
systemctl mask --quiet systemd-networkd-wait-online.service apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service man-db.timer
# keep the address setup cloud-init wrote; without cloud-init nothing rewrites it
apt-get update -qq
sync"""
    r = ssh(port, tidy, timeout=900)
    if r.returncode:
        down()
        sys.exit("Preparing the test machine failed.")
    ssh(port, "poweroff", capture_output=True)
    p.wait(timeout=180)
    os.remove(STATE)
    os.replace(work, READY)


def up():
    s = state()
    if s and alive(s["pid"]):
        print("The test machine is already running.")
        return
    fetch.fetch_qemu()
    if not os.environ.get("VM_IMAGE"):
        fetch.fetch_image()
    if not os.path.exists(READY):
        provision()
    t = time.time()
    overlay(DISK, READY)
    p, port = start(DISK, [])
    wait_ssh(p, port, 115)
    print("The test machine is up after %d seconds (ssh on 127.0.0.1:%d)." % (time.time() - t, port))


def need():
    s = state()
    if not s or not alive(s["pid"]):
        sys.exit("The test machine is not running. Start it with linux/vm/up.sh.")
    return s


def down():
    s = state()
    if s and alive(s["pid"]):
        ssh(s["port"], "poweroff", capture_output=True, timeout=20)
        for _ in range(60):
            if not alive(s["pid"]):
                break
            time.sleep(1)
        if alive(s["pid"]):
            quiet(["taskkill", "/PID", str(s["pid"]), "/F"])
    for f in (STATE, DISK):
        for _ in range(10):
            try:
                os.remove(f)
                break
            except FileNotFoundError:
                break
            except PermissionError:
                time.sleep(1)
    print("The test machine is off.")


if __name__ == "__main__":
    what, rest = sys.argv[1], sys.argv[2:]
    if what == "up":
        up()
    elif what == "down":
        down()
    elif what == "run":
        # Piped input goes through, so "run.sh sh -s < script.sh" works.
        feed = subprocess.DEVNULL if sys.stdin.isatty() else sys.stdin
        sys.exit(ssh(need()["port"], " ".join(rest), stdin=feed).returncode)
    elif what == "put":
        dest = rest[1] if len(rest) > 1 else "/root/"
        sys.exit(subprocess.run(ssh_args("scp", need()["port"]) + ["-q", "-r", rest[0], "root@127.0.0.1:" + dest],
                                creationflags=HIDDEN, stdin=subprocess.DEVNULL, stdout=sys.stdout,
                                stderr=sys.stderr).returncode)
