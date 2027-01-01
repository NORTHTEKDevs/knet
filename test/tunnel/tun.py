# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What the tests of the tunnel share."""
import base64, ctypes, json, os, pathlib, shutil, socket, struct, subprocess, sys, threading, time, traceback

HERE = pathlib.Path(__file__).resolve().parent
sys.path.append(str(HERE.parent / 'vpnd'))
from vpnd import Vpnd
sys.path.append(str(HERE.parent))
from beside import free_port, full_speed
OUT = HERE / 'out'
KNET = pathlib.Path(os.environ.get('TUN_KNET') or OUT / 'knet.exe')
K = ctypes.WinDLL('kernel32', use_last_error=True)
K.OpenProcess.restype = ctypes.c_void_p
K.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
K.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
K.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
K.CloseHandle.argtypes = [ctypes.c_void_p]
K.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
HIDDEN = 0x08000000


def alive(pid):
    h = K.OpenProcess(0x100000, 0, pid)
    if not h:
        return False
    r = K.WaitForSingleObject(h, 0)
    K.CloseHandle(h)
    return r == 258


def gone(pid, limit):
    """Seconds until the process had ended, or an error."""
    t = time.time()
    while alive(pid):
        assert time.time() - t < limit, f'process still there after {limit} s'
        time.sleep(0.02)
    return time.time() - t


def handles(pid):
    h = K.OpenProcess(0x1000, 0, pid)
    n = ctypes.c_uint32()
    K.GetProcessHandleCount(h, ctypes.byref(n))
    K.CloseHandle(h)
    return n.value


class Way:
    """The driver of way.kry and inner.kry."""
    def __init__(self, tunnel=None, name='way'):
        self.dir = OUT / 'work' / f'{name}-{os.getpid()}'
        # Windows gives the number of a process again
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True)
        env = {**os.environ, 'KNET_TEST': str(self.dir)}
        env.pop('KNET_TUNNEL', None)
        if tunnel:
            env['KNET_TUNNEL'] = tunnel
        self.p = subprocess.Popen([str(OUT / 'way.exe')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, creationflags=HIDDEN)
        self.files = 0

    def __call__(self, *words):
        self.p.stdin.write((' '.join(map(str, words)) + '\n').encode())
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        assert line, f'the driver ended at {words}'
        return line.decode().rstrip('\r\n')

    def start(self, text, kind=2, user='-', password='-', names=0):
        self.files += 1
        f = self.dir / f'{self.files}.conf'
        f.write_text(text, newline='\n')
        return self('start', kind, f, user, password, names)

    def state(self):
        n, _, says = self('state').partition(' ')
        return int(n), says

    def until(self, want, limit):
        t = time.time()
        while True:
            s = self.state()
            if s[0] == want:
                return time.time() - t
            assert time.time() - t < limit, f'state {s} instead of {want} after {limit} s'
            time.sleep(0.02)

    def end(self):
        try:
            self.p.stdin.write(b'quit\n')
            self.p.stdin.flush()
            self.p.wait(10)
        except Exception:
            self.p.kill()


def notes(f):
    try:
        return [json.loads(line) for line in open(f)]
    except FileNotFoundError:
        return []


class Tunnel:
    """`knet tunnel` itself. text: the server's file."""
    def __init__(self, text, kind=1, user='', password='', names=0, args=(), exe=None, parent=None, wait=True):
        self.secret = os.urandom(32)
        self.lines, self.at = [], time.time()
        self.p = subprocess.Popen([str(exe or KNET), 'tunnel', '--parent', str(parent or os.getpid()), *map(str, args)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=HIDDEN,
                                  env={**os.environ, 'KNET_TEST': str(OUT / 'work')})
        self.pid = self.p.pid
        t, u, w = text.encode(), user.encode(), password.encode()
        self.p.stdin.write(self.secret + bytes([kind, names, 0, 0]) + struct.pack('>IHH', len(t), len(u), len(w)) + t + u + w)
        self.p.stdin.flush()
        self.news = threading.Condition()
        threading.Thread(target=self.read, daemon=True).start()
        if wait:
            self.port = int(self.wait('port ', 10).split()[1])

    def read(self):
        for line in self.p.stdout:
            with self.news:
                self.lines.append((time.time() - self.at, line.decode().rstrip('\r\n')))
                self.news.notify_all()
        with self.news:
            self.lines.append((time.time() - self.at, 'END'))
            self.news.notify_all()

    def wait(self, start, limit, after=0):
        """The first line that begins so, from line number `after` on."""
        end = time.time() + limit
        with self.news:
            while True:
                for _, line in self.lines[after:]:
                    if line.startswith(start):
                        return line
                left = end - time.time()
                assert left > 0 and self.lines[-1:] != [(self.lines[-1][0], 'END')] if self.lines else left > 0, \
                    f'no "{start}" within {limit} s: {self.lines}'
                self.news.wait(left)

    def state(self, n, limit, after=None):
        """Waits until this is the state now. Seconds it took."""
        t = time.time()
        while True:
            with self.news:
                states = [line for _, line in self.lines if line.startswith('state ')]
                if states and states[-1].startswith(f'state {n}'):
                    return time.time() - t
                assert time.time() - t < limit, f'not state {n} within {limit} s: {self.lines}'
                self.news.wait(0.1)

    def says(self):
        with self.news:
            return [line for _, line in self.lines if line.startswith('state ')][-1]

    def inner(self, kind, addr=None, port=0, limit=10, secret=None, wait=True):
        """A connection on the inner link; (socket, status)."""
        s = socket.create_connection(('127.0.0.1', self.port), 5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(limit)
        s.sendall((secret or self.secret) + bytes([kind, 0, 0]) + ip16(addr) + struct.pack('>H', port))
        if not wait:
            return s, None
        try:
            b = s.recv(1)
        except ConnectionError:
            b = b''
        return s, b[0] if b else None

    def end(self, limit=5):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(limit)
        except subprocess.TimeoutExpired:
            self.p.kill()
            raise AssertionError('the tunnel did not end when its standard input closed')

    def usage(self):
        return usage(self.pid)


def wg_text(port):
    """A WireGuard file for a server on 127.0.0.1 that knows nothing of it."""
    key = lambda: base64.b64encode(os.urandom(32)).decode()
    return (f'[Interface]\nPrivateKey = {key()}\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n'
            f'[Peer]\nPublicKey = {key()}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n')


def ip16(a):
    if a is None:
        return bytes(16)
    if isinstance(a, bytes):
        return a
    return socket.inet_pton(socket.AF_INET6, a) if ':' in a else b'\0' * 10 + b'\xff\xff' + socket.inet_aton(a)


class Counters(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_uint32), ('faults', ctypes.c_uint32)] + [(n, ctypes.c_size_t) for n in (
        'peak', 'working', 'qpp', 'qp', 'qnp', 'qn', 'pagefile', 'peakpagefile', 'private')]


P = ctypes.WinDLL('psapi')
P.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
K.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p] * 4


def usage(pid):
    """Private KB, handles, seconds of processor time."""
    h = K.OpenProcess(0x1410, 0, pid)
    c = Counters()
    c.cb = ctypes.sizeof(c)
    P.GetProcessMemoryInfo(h, ctypes.byref(c), c.cb)
    n = ctypes.c_uint32()
    K.GetProcessHandleCount(h, ctypes.byref(n))
    t = [ctypes.c_uint64() for _ in range(4)]
    K.GetProcessTimes(h, *map(ctypes.byref, t))
    K.CloseHandle(h)
    return c.private // 1024, n.value, (t[2].value + t[3].value) / 1e7


def rights(pid):
    """(privileges, integrity level, child processes forbidden) of a process."""
    a = ctypes.WinDLL('advapi32', use_last_error=True)
    a.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    a.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    K.GetProcessMitigationPolicy.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    h, token, n = K.OpenProcess(0x1000, 0, pid), ctypes.c_void_p(), ctypes.c_uint32()
    assert a.OpenProcessToken(h, 8, ctypes.byref(token)), ctypes.get_last_error()
    buf = ctypes.create_string_buffer(4096)
    assert a.GetTokenInformation(token, 3, buf, 4096, ctypes.byref(n))
    privileges = int.from_bytes(buf.raw[:4], 'little')
    assert a.GetTokenInformation(token, 25, buf, 4096, ctypes.byref(n))
    # the label's SID ends the block; its last number is the level
    level = int.from_bytes(buf.raw[n.value - 4:n.value], 'little')
    policy = ctypes.c_uint32()
    K.GetProcessMitigationPolicy(h, 13, ctypes.byref(policy), 4)
    K.CloseHandle(token)
    K.CloseHandle(h)
    return privileges, level, bool(policy.value & 1)


def cycles(pid):
    """Processor cycles it has used."""
    h, n = K.OpenProcess(0x1000, 0, pid), ctypes.c_uint64()
    K.QueryProcessCycleTime.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    K.QueryProcessCycleTime(h, ctypes.byref(n))
    K.CloseHandle(h)
    return n.value


def suspend(pid, stop):
    """Stops a process, or lets it go on."""
    nt = ctypes.WinDLL('ntdll')
    f = nt.NtSuspendProcess if stop else nt.NtResumeProcess
    f.argtypes = [ctypes.c_void_p]
    h = K.OpenProcess(0x800, 0, pid)
    assert h and f(h) == 0
    K.CloseHandle(h)


def free_udp():
    return free_port(kind=socket.SOCK_DGRAM)


class Names:
    """A name server on 127.0.0.1: A records of the names it knows, else "no such name"."""
    def __init__(self, names):
        self.names, self.asked = names, {}
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(('127.0.0.1', 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                q, who = self.s.recvfrom(4096)
            except ConnectionError:
                continue
            except OSError:
                return
            words, at = [], 12
            while q[at]:
                words.append(q[at + 1:at + 1 + q[at]].decode())
                at += 1 + q[at]
            name, kind = '.'.join(words).lower(), q[at + 2]
            self.asked[name] = self.asked.get(name, 0) + 1
            a = self.names.get(name) if kind == 1 else None
            head = q[:2] + bytes([0x81, 0x80 if name in self.names else 0x83, 0, 1, 0, 1 if a else 0, 0, 0, 0, 0])
            record = b'\xc0\x0c\0\1\0\1\0\0\0\x05\0\4' + socket.inet_aton(a) if a else b''
            self.s.sendto(head + q[12:at + 5] + record, who)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.s.close()


def run_parts(name, parts, alone=(), args=()):
    """The parts named on the command line, or all of them. Several run side by side, each in a
    Python of its own, for in one they would slow each other down; those of `alone`, which measure
    time, come one after another when the others are done. Exits."""
    every = list(parts) + list(alone)
    wanted = [p for p in every if p.__name__ in sys.argv[1:]] or every
    if len(wanted) == 1:
        try:
            wanted[0]()
            code = 0
        except BaseException as e:
            print(f'FAILED {wanted[0].__name__}: {e!r}\n' + traceback.format_exc(), flush=True)
            code = 1
        sys.stdout.flush()
        os._exit(code)
    failed, turns = [], threading.Semaphore(8)

    def run(p):
        with turns:
            try:
                r = subprocess.run([sys.executable, '-I', sys.argv[0], *args, p.__name__], capture_output=True, text=True, errors='replace',
                                   stdin=subprocess.DEVNULL, creationflags=HIDDEN, timeout=150)
                text, code = r.stdout + r.stderr, r.returncode
            except subprocess.TimeoutExpired:
                text, code = f'FAILED {p.__name__}: still busy after 150 s\n', 1
            print(text, end='', flush=True)
            if code:
                failed.append(p.__name__)
    threads = [threading.Thread(target=run, args=(p,)) for p in wanted if p not in alone]
    [t.start() for t in threads]
    [t.join() for t in threads]
    [run(p) for p in wanted if p in alone]
    print('FAILED ' + name + ': ' + ' '.join(failed) if failed else 'PASS ' + name, flush=True)
    os._exit(1 if failed else 0)
