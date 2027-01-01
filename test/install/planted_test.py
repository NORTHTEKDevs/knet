# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What pack/windows.py makes of knet.exe: a file with the name of a DLL that it
imports, put beside it, is not loaded, and Windows is told how to treat it.
`python planted_test.py [knet.exe]`; without one, the program is built and treated
as package.sh does it."""
import ctypes
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORK = HERE / 'build' / 'planted'
FLAGS = subprocess.CREATE_NO_WINDOW
# no "cannot start" box on the screen when a planted file is loaded; children inherit it
ctypes.windll.kernel32.SetErrorMode(0x8003)

shutil.rmtree(WORK, ignore_errors=True)
WORK.mkdir(parents=True)
exe = WORK / 'knet.exe'
if len(sys.argv) > 1:
    shutil.copy(sys.argv[1], exe)
else:
    subprocess.run([str(ROOT / 'kryos' / 'bin' / 'kryos.exe'), 'build', str(ROOT), '-o', str(exe)], check=True, creationflags=FLAGS)
    subprocess.run([sys.executable, '-I', str(ROOT / 'pack' / 'windows.py'), str(exe), str(WORK / 'knet.ico'), '0.0.0'], check=True, creationflags=FLAGS)


def run():
    # an unknown word: it prints how to call it and ends with 2
    return subprocess.run([str(exe), 'nonsense'], capture_output=True, timeout=30, creationflags=FLAGS).returncode


bad = 0
for name in (None, 'VCRUNTIME140.dll', 'bcrypt.dll'):
    if name:
        (WORK / name).write_bytes(b'planted, not a library')
    code = run()
    ok = code == 2
    bad += not ok
    what = f'with {name} planted beside it, knet.exe loads the real one' if name else 'it starts'
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok else f'  [exit {code & 0xFFFFFFFF:#x}]'))
    if name:
        (WORK / name).unlink()

# its manifest, read the way Windows reads it: a context made from it has today's controls in it
k = ctypes.WinDLL('kernel32', use_last_error=True)


class ActCtx(ctypes.Structure):
    _fields_ = [('size', ctypes.c_uint32), ('flags', ctypes.c_uint32), ('source', ctypes.c_wchar_p), ('arch', ctypes.c_uint16), ('lang', ctypes.c_uint16),
                ('folder', ctypes.c_wchar_p), ('resource', ctypes.c_void_p), ('app', ctypes.c_wchar_p), ('module', ctypes.c_void_p)]


k.CreateActCtxW.restype = ctypes.c_void_p
c = ActCtx(size=ctypes.sizeof(ActCtx), flags=8, source=str(exe), resource=1)
h = k.CreateActCtxW(ctypes.byref(c))
found = []
if h != ctypes.c_void_p(-1).value:
    cookie = ctypes.c_size_t()
    k.ActivateActCtx(ctypes.c_void_p(h), ctypes.byref(cookie))
    path = ctypes.create_unicode_buffer(400)
    n = k.SearchPathW(None, 'comctl32.dll', None, 400, path, None)
    found = path.value.lower() if n else 'none'
    k.DeactivateActCtx(0, cookie)
    k.LoadLibraryExW.restype = ctypes.c_void_p
    k.FindResourceW.restype = k.LoadResource.restype = k.LockResource.restype = ctypes.c_void_p
    lib = ctypes.c_void_p(k.LoadLibraryExW(str(exe), None, 2))
    r = ctypes.c_void_p(k.FindResourceW(lib, ctypes.c_void_p(1), ctypes.c_void_p(24)))
    text = ctypes.string_at(k.LockResource(ctypes.c_void_p(k.LoadResource(lib, r))), k.SizeofResource(lib, r)).decode()
for ok, what in (('winsxs' in found and 'common-controls_' in found and '_6.0.' in found, "its boxes have today's buttons"),
                 (bool(found) and '>PerMonitorV2<' in text and 'level="asInvoker"' in text, 'nothing it shows is stretched, and it asks for no rights'),
                 (bool(found) and 'name="Northtek.knet"' in text, 'its manifest says who made it')):
    bad += not ok
    print(('ok   ' if ok else 'FAIL ') + what + ('' if ok else f'  [{found}]'))
print(f'{bad} failed')
raise SystemExit(1 if bad else 0)
