# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The packaged program in test mode: what the end to end tests share."""
import ctypes
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'app'))
import lib   # noqa: E402

lib.EXE = pathlib.Path(os.environ.get('KNET_EXE') or ROOT / 'dist' / 'knet' / 'knet.exe')
lib.BUILD = HERE / 'build'
lib.BUILD.mkdir(exist_ok=True)


def curl(*args):
    r = subprocess.run(['curl', '-s', '-m', '20', *args], capture_output=True, text=True, encoding='utf-8', errors='replace', creationflags=lib.FLAGS)
    return r.returncode, r.stdout


def trace_ip(*args):
    """The address https://1.1.1.1/cdn-cgi/trace saw. Never printed: it may be the home address."""
    _, out = curl(*args, 'https://1.1.1.1/cdn-cgi/trace')
    return next((l[3:] for l in out.splitlines() if l.startswith('ip=')), '')


def socks(port, host, dport):
    s = socket.create_connection(('127.0.0.1', port), 15)
    s.sendall(b'\5\1\0')
    assert s.recv(2) == b'\5\0'
    h = host.encode()
    s.sendall(b'\5\1\0\3' + bytes([len(h)]) + h + struct.pack('>H', dport))
    r = s.recv(10)
    if len(r) < 2 or r[1]:
        s.close()
        raise ConnectionRefusedError(r[1:2])
    return s


def tcp_table():
    """(local, remote, state, pid) of every TCP connection."""
    out = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, creationflags=lib.FLAGS).stdout
    return [(p[1], p[2], p[3], int(p[4])) for p in (l.split() for l in out.splitlines()) if len(p) == 5 and p[0] == 'TCP']


def windows_of(pids):
    """Visible windows of these processes."""
    u = ctypes.WinDLL('user32')
    found = []

    def one(hwnd, _):
        pid = wintypes.DWORD()
        u.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        if pid.value in pids and u.IsWindowVisible(wintypes.HWND(hwnd)):
            found.append(hwnd)
        return True

    u.EnumWindows(ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)(one), 0)
    return found


def fresh_url(k):
    """A second start writes a new one-time code to url.txt."""
    (k.dir / 'url.txt').unlink()
    subprocess.run([str(lib.EXE)], env=k.env, creationflags=lib.FLAGS, timeout=20,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return k.url()


def no_addresses(text):
    """Page text for the log: every address is blanked, one of them may be the home's."""
    text = re.sub(r'(?<![\w.])(\d{1,3}\.){3}\d{1,3}(?![\w.])', '<ip>', text)
    return re.sub(r'(?<![\w:])[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,7}', '<ip6>', text)


def name_server(address='127.77.0.53'):
    """A name server on loopback that asks 1.1.1.1: the test server's own one."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 53))

    def one(q, who):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
            up.settimeout(5)
            try:
                up.sendto(q, ('1.1.1.1', 53))
                s.sendto(up.recv(4096), who)
            except OSError:
                pass

    def serve():
        while True:
            try:
                q, who = s.recvfrom(4096)
            except ConnectionResetError:
                continue
            except OSError:
                return
            threading.Thread(target=one, args=(q, who), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return s


class OwnServer:
    """knet server, not the practice one, listening on 127.0.0.1 only (so no
    firewall window), with its own name server: it can do what a rented one does."""

    def __init__(self, name, prefix='2001:db8:5::/64'):
        self.folder, self.port = lib.BUILD / name, lib.free_port()
        shutil.rmtree(self.folder, ignore_errors=True)
        self.code = lib.setup_code(self.folder, self.port, prefix)
        with open(self.folder / 'server.conf', 'a') as f:
            f.write('listen = 127.0.0.1\nnameserver = 127.77.0.53\n')
        self.dns = name_server()
        self.log = open(self.folder / 'server.log', 'w')
        self.start()

    def start(self):
        self.proc = subprocess.Popen([str(lib.EXE), 'server', '--dir', str(self.folder), '--port', str(self.port)],
                                     creationflags=lib.FLAGS, stdout=self.log, stderr=subprocess.STDOUT)
        assert lib.wait(lambda: lib.listening(self.port), 10), 'server does not listen'

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(5)
        self.dns.close()
        self.log.close()


def build_loop():
    """knet.exe where 127.77.0.0/16 plays the internet, built like the packaged
    one, so that a test site on this PC can stand in for a real one."""
    out = lib.BUILD / 'loop' / 'knet.exe'
    work = lib.BUILD / 'loop-src'
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(ROOT / 'src', work / 'src')
    shutil.copy(ROOT / 'kryos.toml', work / 'kryos.toml')
    subprocess.run([sys.executable, '-I', str(ROOT / 'test' / 'common' / 'patch_addr.py'), str(work / 'src' / 'addr.kry')], check=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    if os.environ.get('KNET_BUILD') == 'debug':
        command = [os.environ.get('KRYOS') or str(ROOT / 'kryos' / 'bin' / 'kryos.exe'), 'build', str(work), '-o', str(out)]
    else:
        command = [shutil.which('bash'), (ROOT / 'linux' / 'llvm-windows.sh').as_posix(), work.as_posix(), out.as_posix()]
    r = subprocess.run(command, capture_output=True, text=True, creationflags=lib.FLAGS)
    if r.returncode:
        raise SystemExit(r.stdout + r.stderr)
    shutil.rmtree(out.parent / 'ui', ignore_errors=True)
    shutil.copytree(ROOT / 'ui', out.parent / 'ui')
    return out


class Cost(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in
                ('peak_ws', 'ws', 'q1', 'q2', 'q3', 'q4', 'pagefile', 'peak_pagefile', 'private')]


def cost(pid):
    """(private KB, handles, seconds of processor time) of a process of ours."""
    k = ctypes.WinDLL('kernel32')
    k.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k.OpenProcess(0x1000, False, pid))
    m = Cost(cb=ctypes.sizeof(Cost))
    n = wintypes.DWORD()
    times = [wintypes.FILETIME() for _ in range(4)]
    k.K32GetProcessMemoryInfo(h, ctypes.byref(m), m.cb)
    k.GetProcessHandleCount(h, ctypes.byref(n))
    k.GetProcessTimes(h, *(ctypes.byref(t) for t in times))
    k.CloseHandle(h)
    cpu = sum((t.dwHighDateTime << 32 | t.dwLowDateTime) for t in times[2:]) / 1e7
    return m.private // 1024, n.value, cpu
