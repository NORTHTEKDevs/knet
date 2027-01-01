# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A desktop of its own for tests that open knet's window: a real one, but nobody sees it, and it
takes nothing away from whoever uses the PC. desk.enter() runs the calling script on it."""
import ctypes
import msvcrt
import os
import subprocess
import sys
from ctypes import wintypes as w

u = ctypes.WinDLL('user32', use_last_error=True)
k = ctypes.WinDLL('kernel32', use_last_error=True)
u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))    # or Windows tells us smaller sizes than there are
for f, back, takes in ((u.CreateDesktopW, w.HANDLE, [w.LPCWSTR, w.LPCWSTR, ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.c_void_p]), (u.CloseDesktop, w.BOOL, [w.HANDLE]),
                       (u.FindWindowExW, w.HWND, [w.HWND, w.HWND, w.LPCWSTR, w.LPCWSTR]), (u.MonitorFromWindow, w.HANDLE, [w.HWND, w.DWORD]), (u.PostMessageW, w.BOOL, [w.HWND, w.UINT, w.WPARAM, w.LPARAM]),
                       (u.SendMessageTimeoutW, w.LPARAM, [w.HWND, w.UINT, w.WPARAM, w.LPARAM, w.UINT, w.UINT, ctypes.c_void_p]),
                       (k.CreateProcessW, w.BOOL, [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD, ctypes.c_void_p, w.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p])):
    f.restype, f.argtypes = back, takes


class Start(ctypes.Structure):
    _fields_ = [('cb', w.DWORD), ('a', w.LPWSTR), ('desktop', w.LPWSTR), ('title', w.LPWSTR), ('place', w.DWORD * 7), ('flags', w.DWORD), ('show', w.WORD), ('b', w.WORD), ('c', ctypes.c_void_p),
                ('input', w.HANDLE), ('output', w.HANDLE), ('error', w.HANDLE)]


def enter():
    """Goes on only on that desktop; elsewhere it runs the script there and ends with its code."""
    if os.environ.get('KNET_DESK'):
        return
    name = f'knet-test-{os.getpid()}'
    desk = u.CreateDesktopW(name, None, None, 0, 0x10000000, None)
    if not desk:
        raise SystemExit('Windows gave no desktop: ' + str(ctypes.WinError(ctypes.get_last_error())))
    os.environ['KNET_DESK'] = name
    sys.stdout.flush()
    s, out = Start(), (w.HANDLE * 4)()
    s.cb, s.desktop, s.flags = ctypes.sizeof(s), name, 0x100
    s.output = s.error = msvcrt.get_osfhandle(1)
    os.set_handle_inheritable(s.output, True)
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline([sys.executable, '-u', *sys.argv]))
    if not k.CreateProcessW(None, line, None, None, True, 0x08000000, None, None, ctypes.byref(s), out):
        raise SystemExit('It did not start there: ' + str(ctypes.WinError(ctypes.get_last_error())))
    code = w.DWORD()
    try:
        k.WaitForSingleObject(w.HANDLE(out[0]), 0xffffffff)
        k.GetExitCodeProcess(w.HANDLE(out[0]), ctypes.byref(code))
    except BaseException:
        k.TerminateProcess(w.HANDLE(out[0]), 1)
        raise
    u.CloseDesktop(desk)
    sys.exit(code.value)


class Window:
    """One window, as Windows and a hand know it."""

    def __init__(self, handle):
        self.handle = handle
        pid = w.DWORD()
        u.GetWindowThreadProcessId(w.HWND(handle), ctypes.byref(pid))
        self.pid = pid.value

    def __repr__(self):
        return f'window {self.handle:x} of {self.pid} {self.size()}'

    def there(self):
        return bool(u.IsWindow(w.HWND(self.handle)))

    def seen(self):
        return bool(u.IsWindowVisible(w.HWND(self.handle)))

    def small(self):
        return bool(u.IsIconic(w.HWND(self.handle)))

    def title(self):
        t = ctypes.create_unicode_buffer(200)
        u.GetWindowTextW(w.HWND(self.handle), t, 200)
        return t.value

    def scale(self):
        return u.GetDpiForWindow(w.HWND(self.handle)) / 96

    def size(self):
        """Of the inside, in screen pixels."""
        r = w.RECT()
        u.GetClientRect(w.HWND(self.handle), ctypes.byref(r))
        return r.right, r.bottom

    def frame(self):
        r = w.RECT()
        u.GetWindowRect(w.HWND(self.handle), ctypes.byref(r))
        return r.left, r.top, r.right - r.left, r.bottom - r.top

    def room(self):
        """The part of its display that windows may fill: left, top, width, height."""
        i = (w.DWORD * 10)(40)
        u.GetMonitorInfoW(w.HANDLE(u.MonitorFromWindow(w.HWND(self.handle), 2)), i)
        left, top, right, bottom = (ctypes.c_int(v).value for v in i[5:9])
        return left, top, right - left, bottom - top

    def place(self, x, y, wide, high):
        u.SetWindowPos(w.HWND(self.handle), None, x, y, wide, high, 0x14)

    def show(self, how):
        u.ShowWindow(w.HWND(self.handle), how)

    def post(self, message, a=0, b=0):
        u.PostMessageW(self.handle, message, a, b)

    def close(self):
        self.post(0x10)

    def click(self, x, y):
        """In CSS pixels of the inside."""
        s = self.scale()
        at = int(y * s) << 16 | int(x * s)
        self.post(0x200, 0, at)
        self.post(0x201, 1, at)
        self.post(0x202, 0, at)

    def key(self, code):
        self.post(0x100, code, 1)
        self.post(0x101, code, 0xC0000001)

    def answers(self, ms=3000):
        """Does it still listen to Windows?"""
        return bool(u.SendMessageTimeoutW(self.handle, 0, 0, 0, 2, ms, ctypes.byref(ctypes.c_size_t())))


def windows(kind='knet-window', pids=None):
    """All windows of this kind on this desktop, of these processes only."""
    out, at = [], None
    while at := u.FindWindowExW(None, at, kind, None):
        x = Window(at)
        if pids is None or x.pid in pids:
            out.append(x)
    return out
