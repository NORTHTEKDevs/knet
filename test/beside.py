# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What tests that run beside each other share: ports nobody else gets, and one turn for those with
many connections. Every checkout on this PC shares them too, through %TEMP%/knet-test. And lines for a file that several
write to."""
import ctypes
import os
import pathlib
import random
import socket
import subprocess
import tempfile
import time

KERNEL = ctypes.WinDLL('kernel32', use_last_error=True)
KERNEL.CreateFileW.restype = ctypes.c_void_p
KERNEL.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
KERNEL.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
KERNEL.CloseHandle.argtypes = [ctypes.c_void_p]
KERNEL.OpenProcess.restype = ctypes.c_void_p
KERNEL.GetProcessInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]
SHARED = pathlib.Path(tempfile.gettempdir()) / 'knet-test'
CHANCE = random.SystemRandom()    # also for a test that has set the seed of "random"


def add_line(path, text):
    """A line at the end of a file, whole, however many write one at that moment. open(path, 'a')
    looks for the end and writes then: two at once write over each other, and a line is lost."""
    data, n = text.encode() + b'\n', ctypes.c_uint()
    h = KERNEL.CreateFileW(str(path), 4, 7, None, 4, 128, None)      # only "append"; everybody may read and write; made if missing
    if h == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not KERNEL.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        KERNEL.CloseHandle(h)


def full_speed(pid):
    """This process told Windows not to slow it down on battery (4: ProcessPowerThrottling)."""
    h = KERNEL.OpenProcess(0x1000, False, pid)
    if not h:
        return False
    version_control_state = (ctypes.c_uint * 3)(1, 0, 0)
    ok = KERNEL.GetProcessInformation(h, 4, version_control_state, 12)
    KERNEL.CloseHandle(h)
    return bool(ok) and version_control_state[1] & 1 == 1 and version_control_state[2] & 1 == 0


def free_port(ip='127.0.0.1', kind=socket.SOCK_STREAM):
    """A port that is free, and that no other test gets within the next hour. Asking Windows for
    any port and closing it again is not enough: it gives the same one to the next who asks."""
    marks = SHARED / 'ports'
    marks.mkdir(parents=True, exist_ok=True)
    for _ in range(3000):
        # below those Windows gives to outgoing connections
        port = CHANCE.randrange(20000, 49000)
        mark = marks / str(port)
        try:
            os.close(os.open(mark, os.O_CREAT | os.O_EXCL))
        except OSError:
            try:
                if time.time() - mark.stat().st_mtime > 3600:
                    mark.unlink()
            except OSError:
                pass
            continue
        with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, kind) as s:
            try:
                s.bind((ip, port))
            except OSError:
                continue
        return port
    raise RuntimeError('no free port')


def time_waits():
    """How many connections Windows still remembers."""
    out = subprocess.run(['netstat', '-an'], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW).stdout
    return out.count('TIME_WAIT')


class SoakLock:
    """For more than 500 connections: one test at a time, and not on a full port table. Windows
    gives the turn back by itself when a test ends in whatever way. KNET_LOCKED=1: whoever
    started this test has the turn already."""

    def __init__(self):
        self.file = None

    def __enter__(self):
        if os.environ.get('KNET_LOCKED'):
            return self
        import msvcrt
        SHARED.mkdir(parents=True, exist_ok=True)
        file = open(SHARED / 'soak.turn', 'a+b')
        said = time.time()
        while True:
            try:
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
                many = time_waits()
                if many < 2000:
                    self.file = file
                    return self
                # do not sit on the turn while the old connections drain
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
                why = f'{many} connections of before are not forgotten yet'
            except OSError:
                why = 'another test has the turn'
            if time.time() - said > 30:
                said = time.time()
                print('   waiting: ' + why, flush=True)
            time.sleep(2)

    def __exit__(self, *a):
        if self.file:
            import msvcrt
            self.file.seek(0)
            msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
            self.file.close()
            self.file = None
