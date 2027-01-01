# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""knet's own window as Windows has it: one window, opened, brought to the front, put back in its place,
replaced after a fault and closed at the right time. It is the real one, on a desktop nobody sees."""
import ctypes
import subprocess
import time

import desk
import lib
from lib import check

desk.enter()

WAKE = lambda k: subprocess.run([str(lib.EXE)], env=k.env, creationflags=lib.FLAGS, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
said = lambda k: [e['text'] for e in k.get('events')]
nt, k32, core = ctypes.WinDLL('ntdll'), ctypes.WinDLL('kernel32'), ctypes.WinDLL('shcore')


def shown(k, but=None):
    """Its window, when it is there and seen."""
    return lib.wait(lambda: next((w for w in desk.windows(pids=[p for p, _ in lib.children(k.proc.pid)]) if w.seen() and w.handle != but), None), 15)


def process(pid, what, rights=0x801):
    h = k32.OpenProcess(rights, False, pid)
    what(ctypes.c_void_p(h))
    k32.CloseHandle(ctypes.c_void_p(h))


def closed(w, seconds=6):
    return lib.wait(lambda: not w.there() and not lib.alive(w.pid), seconds)


def sharp(pid):
    """Does Windows leave what this process shows as it is on displays of any scale?"""
    how = ctypes.c_int(-1)
    process(pid, lambda h: core.GetProcessDpiAwareness(h, ctypes.byref(how)), 0x1400)
    return how.value == 2


started = []
try:
    # --- it opens --------------------------------------------------------------------
    since = time.time()
    # its usual port belongs to the knet that is installed on this PC, which may be on
    k = lib.Knet('window', env={'KNET_TEST_WINDOW': '1'}, settings={'proxy_port': lib.free_port()})
    started.append(k)
    w = shown(k)
    took = time.time() - since
    check(w is not None and w.title() == 'knet', 'started, knet shows its own window', w)
    check(lib.within(took, 4), 'within four seconds', round(took, 1))
    check(len(desk.windows()) == 1 and [n.lower() for _, n in lib.children(k.proc.pid)] == ['knet.exe'], 'one window, and no other program but knet itself', lib.children(k.proc.pid))
    wide, high = w.size()
    s = w.scale()
    check(abs(wide / s - 1180) < 2 and 500 < high / s < 781, 'as large as it was made for, or as the screen has room', (wide / s, high / s))
    check(lib.wait(lambda: k.get('state')['status'] == 'off', 5) and w.answers(), 'and it listens')
    check(sharp(k.proc.pid) and sharp(w.pid), 'its menu, its boxes and the window are drawn for this display, not stretched')

    # --- a hand in it ----------------------------------------------------------------
    time.sleep(1 + lib.busy())    # it is there a tenth of a second after the window, on a calm PC
    w.click(1086, 74)
    check(lib.wait(lambda: k.get('state')['wanted'], 5), 'a click on the big switch turns knet on')
    check(lib.wait(lambda: k.get('state')['status'] == 'on', 15), 'and it gets there', k.get('state')['why'])
    w.click(90, 640)    # nothing is there
    w.key(0x1B)
    check(w.answers() and k.get('state')['wanted'], 'a click beside everything and Escape do nothing')

    # --- one window, whatever is clicked ----------------------------------------------
    w.show(6)
    check(lib.wait(w.small, 3), 'put away to the taskbar')
    check(WAKE(k) == 0 and lib.wait(lambda: not w.small(), 5), 'the icon clicked again brings it back')
    for _ in range(3):
        WAKE(k)
    time.sleep(1.5)
    check([x.handle for x in desk.windows()] == [w.handle], 'three more clicks: still that one window', desk.windows())

    # --- closed while it is on: knet stays, and the window comes back in its place -----------
    w.place(60, 50, 1210, 800)
    time.sleep(.5)
    was = w.frame()
    w.close()
    check(closed(w), 'its X closes it, and its process ends')
    time.sleep(2.5)
    check(k.proc.poll() is None and k.get('state')['status'] == 'on', 'knet is on and goes on without it')
    WAKE(k)
    again = shown(k)
    check(again and again.handle != w.handle and again.frame() == was, 'opened again it stands where it stood', (again and again.frame(), was))
    w = again
    # Windows ends it when it shuts down, or the Task Manager does: its place was written down before
    w.place(90, 70, 1130, 760)
    time.sleep(2)
    was = w.frame()
    process(w.pid, lambda h: k32.TerminateProcess(h, 1))
    check(closed(w), 'ended from outside')
    time.sleep(1.5)
    WAKE(k)
    again = shown(k)
    check(again and again.frame() == was, 'and then too it comes back in its place', (again and again.frame(), was))
    w = again
    # its last place was on a larger display, which is not there any more
    w.close()
    check(closed(w), 'closed')
    (k.dir / 'window.txt').write_text('0 4000 -300 6900 1500 120')
    time.sleep(1.5)
    WAKE(k)
    w = shown(k)
    # On a desktop whose bar keeps taking its room and giving it back, knet and this test can see
    # two different rooms: then the window has to fit the one or the other.
    rooms = set()
    for _ in range(12):
        rooms.add(w.room())
        time.sleep(.1)
    if len(rooms) > 1:
        print('     the room this desktop leaves to windows changes while we look:', sorted(rooms), flush=True)
    x, y, a, b = w.frame()
    fits = [x >= left and y >= top and x + a <= left + wide and y + b <= top + high and a > wide * .9 and b > high * .9 for left, top, wide, high in rooms]
    check(any(fits), 'a place on a larger display: it fits into this one', (w.frame(), sorted(rooms)))

    # --- a fault in it -----------------------------------------------------------------
    for i in range(2):
        process(w.pid, lambda h: k32.TerminateProcess(h, 0xC0000005))
        again = shown(k, w.handle)
        check(again is not None and k.get('state')['status'] == 'on', f'a fault in the window ({i + 1}): a new one, and knet is on as before', again)
        w = again or w
    check(said(k).count('The window had a fault and was opened again.') == 2, 'and it is said', said(k)[-3:])
    process(w.pid, lambda h: k32.TerminateProcess(h, 0xC0000005))
    time.sleep(3)
    check(not desk.windows() and any('stopped three times' in t for t in said(k)), 'the third fault within a minute: no more of them', said(k)[-2:])
    WAKE(k)
    w = shown(k)
    check(w is not None, 'but a click on the icon opens it again')

    # --- it hangs ----------------------------------------------------------------------
    time.sleep(1)
    WAKE(k)
    time.sleep(6)
    check([x.handle for x in desk.windows()] == [w.handle], 'one that works stays when the icon is clicked', desk.windows())
    process(w.pid, lambda h: nt.NtSuspendProcess(h))
    time.sleep(1.5)
    WAKE(k)
    again = shown(k, w.handle)
    check(again is not None and closed(w), 'a window that hangs is replaced when the icon is clicked', again)
    w = again

    # --- quit --------------------------------------------------------------------------
    k.post('quit')
    check(closed(w, 15) and lib.wait(lambda: k.proc.poll() is not None, 25) and k.proc.returncode == 0, 'quit closes the window and ends with 0', k.proc.poll())

    # --- closed while it is off ----------------------------------------------------------
    k = lib.Knet('window', env={'KNET_TEST_WINDOW': '1'}, settings={'keep_running': False})
    started.append(k)
    w = shown(k)
    time.sleep(2)
    check(k.proc.poll() is None, 'off, with its window open, knet runs')
    w.close()
    check(lib.wait(lambda: k.proc.poll() is not None, 8) and k.proc.returncode == 0, 'off and its window closed: knet ends by itself', k.proc.poll())

    # --- closed, opened again, and then told to end with its window --------------------------
    k = lib.Knet('window', env={'KNET_TEST_WINDOW': '1'})
    started.append(k)
    w = shown(k)
    w.close()
    check(closed(w), 'closed once')
    time.sleep(1.5)
    WAKE(k)
    w = shown(k)
    time.sleep(1.5)
    check(k.put('settings', {'keep_running': False}) is not None and not k.get('settings')['keep_running'], 'and open again, it is told to end with its window')
    time.sleep(3)
    check(k.proc.poll() is None and w.there(), 'it does not end while the window is open', k.proc.poll())
    w.close()
    check(lib.wait(lambda: k.proc.poll() is not None, 8) and k.proc.returncode == 0, 'but with it', k.proc.poll())

    # --- knet ended hard: the window stays, until a new knet has one of its own ---------------
    k = lib.Knet('window', env={'KNET_TEST_WINDOW': '1'})
    started.append(k)
    w = shown(k)
    k.proc.kill()
    k.proc.wait(5)
    time.sleep(4)
    check(w.there() and w.answers(), 'without its knet the window stays and says so')
    k = lib.Knet('window', fresh=False, env={'KNET_TEST_WINDOW': '1'})
    started.append(k)
    new = shown(k)
    check(new is not None and closed(w, 10), 'started again: the new knet has its window, and the old one closes by itself', desk.windows())
    check([x.handle for x in desk.windows()] == [new.handle], 'so there is one', desk.windows())

    # --- a program that cannot show it ----------------------------------------------------
    check(k.stop() == 0, 'quit')
    (lib.EXE.parent / 'ui' / 'app.css').rename(lib.EXE.parent / 'ui' / 'app.off')
    try:
        k = lib.Knet('window', env={'KNET_TEST_WINDOW': '1'})
        started.append(k)
        check(lib.wait(lambda: any('Its files are damaged. Install knet again.' in t for t in said(k)), 10), 'without its files it says what to do', said(k))
        check(k.get('state')['status'] == 'off' and not desk.windows(), 'and knet itself runs')
        check(k.stop() == 0, 'quit')
    finally:
        (lib.EXE.parent / 'ui' / 'app.off').rename(lib.EXE.parent / 'ui' / 'app.css')
finally:
    for x in started:
        if x.proc.poll() is None:
            for pid, _ in lib.children(x.proc.pid):
                process(pid, lambda h: k32.TerminateProcess(h, 1))
            x.proc.kill()
    for x in desk.windows():
        process(x.pid, lambda h: k32.TerminateProcess(h, 1))
lib.done()
