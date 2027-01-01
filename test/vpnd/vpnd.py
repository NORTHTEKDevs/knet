# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A pretend VPN service for tests: starts vpnd, gives the client its configuration file, makes
trouble and tells what has happened. Everything stays on loopback, nothing on this computer is
changed, and the server ends with the test, whatever becomes of the test.

    from vpnd import Vpnd

    with Vpnd.wg(names={"site.test": "127.77.1.5"}) as server:
        text = server.conf()                     # the client's .conf
        server.trouble("down", delay=100, loss=0.01)
        server.facts()["tcp"]                    # connections, with their destinations

    with Vpnd.ovpn(proto="tcp", user="ann:secret") as server:
        text, (user, password) = server.conf(), server.login()     # the client's .ovpn

    with Free(folder, riseup=["Paris", "Miami"], vpngate=["JP"]) as free:
        ...                                      # knet with KNET_TEST=folder finds these three
"""
import atexit
import base64
import ctypes
import json
import os
import queue
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
NO_WINDOW = 0x08000000


class VpndError(Exception):
    """The server said no, or is gone."""


def program(name="vpnd.exe"):
    """Where the program is: named by VPND_EXE, put into .tools/vpnd, or built here."""
    named = os.environ.get("VPND_EXE")
    if named:
        return Path(named).with_name(name)
    tools = [above / ".tools" for above in HERE.parents if (above / ".tools").is_dir()]
    for folder in tools:
        if (folder / "vpnd" / name).exists():
            return folder / "vpnd" / name
    target = tools[-1] / "target-vpnd" if tools else HERE / "target"
    env = dict(os.environ, CARGO_BUILD_JOBS="4", CARGO_TARGET_DIR=str(target))
    done = subprocess.run(["cargo", "build", "--release", "--locked"], cwd=HERE, env=env, capture_output=True, text=True, creationflags=NO_WINDOW)
    if done.returncode:
        raise VpndError("vpnd does not build:\n" + done.stderr[-3000:])
    return target / "release" / name


# Quad9, Cloudflare and Google: a tunnel of knet's opens a connection to each and closes it, to
# see whether anything gets through. Behind every server here one port stands for all three.
DOORS = "9.9.9.9", "1.1.1.1", "8.8.8.8"
_door = None


class _Open(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while self.request.recv(4096):
                pass
        except OSError:
            pass


def door():
    """Where that port is. It takes every connection, says nothing, and closes when the other does."""
    global _door
    if _door is None:
        _door = socketserver.ThreadingTCPServer(("127.77.1.7", 0), _Open)
        _door.daemon_threads = True
        threading.Thread(target=_door.serve_forever, daemon=True).start()
    return "127.77.1.7:%d" % _door.server_address[1]


# A job that ends every process in it when this Python ends, even when it is killed.
_job = None


def _tie(process):
    global _job
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = ctypes.c_void_p
    kernel.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    kernel.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    if _job is None:
        job = kernel.CreateJobObjectW(None, None)
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION: 144 bytes, the flags at 16: kill on close.
        limits = (ctypes.c_uint32 * 36)()
        limits[4] = 0x2000
        if not job or not kernel.SetInformationJobObject(job, 9, limits, 144):
            raise ctypes.WinError(ctypes.get_last_error())
        _job = job
    if not kernel.AssignProcessToJobObject(_job, int(process._handle)):
        raise ctypes.WinError(ctypes.get_last_error())


class Helper:
    """A program that says it is ready with a line of JSON and ends when its input does."""

    def __init__(self, command, wait=60):
        self.process = subprocess.Popen([str(part) for part in command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=NO_WINDOW)
        _tie(self.process)
        self._lines = queue.Queue()
        self._errors = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=lambda: self._errors.extend(self.process.stderr), daemon=True).start()
        atexit.register(self.close)
        try:
            self.ready = self._line(wait)
        except BaseException:
            self.close()
            raise

    def _read(self):
        for line in self.process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _line(self, wait):
        try:
            line = self._lines.get(timeout=wait)
        except queue.Empty:
            raise VpndError(f"no answer within {wait} s") from None
        if line is None:
            self._lines.put(None)
            self.process.wait(5)
            time.sleep(0.05)
            said = b"".join(self._errors).decode(errors="replace").strip()
            raise VpndError(f"the program has ended with {self.process.returncode}: {said}")
        return json.loads(line)

    @property
    def alive(self):
        return self.process.poll() is None

    def close(self):
        """Ends the program: first by closing its input, then for sure."""
        atexit.unregister(self.close)
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(5)
        for pipe in (self.process.stdout, self.process.stderr):
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _one(client):
    return {"client": client} if client else {}


def _options(options):
    """Python names and values as options of the command line."""
    words = []
    for name, value in options.items():
        name = "--" + name.replace("_", "-")
        if value is None or value is False:
            continue
        if value is True:
            words.append(name)
        elif isinstance(value, dict):
            words += [name, json.dumps(value)]
        elif isinstance(value, (list, tuple)):
            for one in value:
                words += [name, one]
        else:
            words += [name, value]
    return words


class Vpnd(Helper):
    """One VPN server. `Vpnd.wg(...)` speaks WireGuard, `Vpnd.ovpn(...)` OpenVPN; the options are
    those of the program (`vpnd.exe` says which), with True for those without a value and a
    list for those that may be repeated."""

    def __init__(self, kind, address="127.0.0.1", port=0, proto=None, **options):
        if "listen" not in options:
            options["listen"] = (proto + ":" if proto else "") + f"{address}:{port}"
        self._lock = threading.Lock()
        self._number = 0
        super().__init__([program(), kind, *_options(options)])
        self.kind = kind
        self.address = address
        self.users = [options["user"]] if isinstance(options.get("user"), str) else options.get("user") or []
        self.port = int(self.ready["listen"][0].rsplit(":", 1)[1])
        for address in DOORS:
            self.map(address + ":443", door())

    @classmethod
    def wg(cls, **options):
        """A WireGuard server: exit, net, net6, names, dns, clients, peer, psk, key, keepalive,
        cookies, mtu, congestion."""
        return cls("wg", **options)

    @classmethod
    def ovpn(cls, preset="riseup", **options):
        """An OpenVPN server, over UDP and TCP on the same port (only one with proto="udp" or
        "tcp"): like Riseup's gateways, like the relays of VPN Gate (preset="vpngate"), or like
        OpenVPN 2.6 itself ("modern"). The options change single things: control="tls-crypt",
        ciphers="AES-128-GCM", v1=True, user="vpn:vpn", tls="1.2", derivation="ekm", ping=1,
        reneg=5 and others."""
        return cls("ovpn", preset=preset, **options)

    def profile(self, proto="udp"):
        """The .ovpn of a client over UDP or TCP."""
        for listen, text in zip(self.ready["listen"], self.ready["profiles"]):
            if listen.startswith(proto):
                return text
        raise VpndError(f"this server does not listen on {proto}")

    def login(self):
        """A user and a password that the server takes, both empty when it asks for none."""
        return tuple(self.users[0].split(":", 1)) if self.users else ("", "")

    def conf(self, client=1, **more):
        """The client's file. OpenVPN: an .ovpn, over UDP if the server takes that. WireGuard:
        the .conf of a client; `more` adds lines to [Interface], such as mtu=1280."""
        if self.kind == "ovpn":
            return self.ready["profiles"][0]
        text = self.ready["clients"][client - 1]["conf"]
        lines = "".join(f"{name.upper() if name == 'mtu' else name} = {value}\n" for name, value in more.items())
        return text.replace("\n\n[Peer]", "\n" + lines + "\n[Peer]") if lines else text

    def do(self, what, wait=60, **args):
        """Sends a command and returns the answer; an error of the server is raised here."""
        with self._lock:
            self._number += 1
            line = json.dumps({"id": self._number, "do": what, **args})
            try:
                self.process.stdin.write(line.encode() + b"\n")
                self.process.stdin.flush()
            except (OSError, ValueError):
                raise VpndError("the server is gone") from None
            answer = self._line(wait)
        if answer.get("error"):
            raise VpndError(answer["error"])
        return answer

    # Trouble.

    def trouble(self, dir="both", add=False, **numbers):
        """Trouble on the way from the client ("up"), to it ("down"), or both: delay and jitter in
        ms, loss, burst, reorder, dup and corrupt as shares from 0 to 1, burst_len in packets,
        reorder_ms, rate in Mbit/s with queue in ms, mtu in bytes, silent. What is not named
        ends, unless `add` says to keep it. It acts on the packets outside the tunnel, those of
        all clients alike. Over TCP, as there, what would be lost comes at least 200 ms late with
        all that is behind it, nothing comes twice or in another order, and what is sent during
        a silence arrives when it ends."""
        self.do("trouble", dir=dir, add=add, **numbers)

    def calm(self, dir="both"):
        """No more trouble."""
        self.do("calm", dir=dir)

    def refuse(self, on=True):
        """Nobody gets a new session."""
        self.do("refuse", on=on)

    def first_only(self, on=True):
        """The first packet of a client is answered, and nothing after it."""
        self.do("first_only", on=on)

    def forget(self, client=None):
        """All sessions are forgotten, as after a restart; the clients are told nothing, but over
        TCP their connections end."""
        self.do("forget", **_one(client))

    def renegotiate(self, client=None):
        """The server asks for new keys now; returns how many clients it asked."""
        return self.do("renegotiate", **_one(client))["asked"]

    def cut(self):
        """Every connection and flow through the tunnel ends; the sessions stay."""
        self.do("cut")

    # OpenVPN only.

    def auth_failed(self, text="", on=True, now=False):
        """New clients are told AUTH_FAILED, with a text if there is one; `now` also those that
        are connected."""
        self.do("auth_failed", text=text, on=on, now=now)

    def restart(self, text="", client=None):
        """Clients are told RESTART, as by a server that is about to start again."""
        return self.do("restart", text=text, **_one(client))["told"]

    def halt(self, text="", client=None):
        """Clients are told HALT: go away and stay away."""
        return self.do("halt", text=text, **_one(client))["told"]

    def say(self, text, client=None):
        """Clients are told anything at all on the control channel, such as "INFO,hello"."""
        return self.do("say", text=text, **_one(client))["told"]

    def certificate(self, is_):
        """What the server shows from now on: "good", "other" (an authority nobody knows),
        "client" (not for servers), "expired", "early" (not valid yet), "name" (for somebody
        else), "stolen" (without its key)."""
        self.do("certificate", **{"is": is_})

    def fresh(self, on=True):
        """Every new session gets an address in the tunnel that nobody has had."""
        self.do("fresh", on=on)

    def push(self, add=(), drop=()):
        """New clients are pushed these options as well, and none that begin with those."""
        self.do("push", add=list(add), drop=list(drop))

    # What the network inside does.

    def names(self, names):
        """More names: {"site.test": "127.77.1.5", "*.wild.test": [..]}; None takes one away."""
        self.do("names", names=names)

    def way(self, to, is_):
        """What happens to packets to `to`, a network, an address, or address:port: "real",
        "refuse", "unreachable", "network", "prohibited" or "silent". "others" stands for all
        that is not on loopback, which is unreachable unless said otherwise."""
        self.do("way", to=to, **{"is": is_})

    def map(self, from_, to):
        """`from_` stands for `to`: map("1.1.1.1:853", "127.77.9.1:4443")."""
        self.do("map", **{"from": from_, "to": to})

    def passes(self, on, *more):
        """Whether what is outside can be reached: the three that knet asks, and `more` addresses.
        Without that a server still lets everybody in and answers for names."""
        for address in (*DOORS, *more):
            self.way(address, "real" if on else "silent")

    def echo(self, on):
        """Whether echo requests are answered."""
        self.do("echo", on=on)

    # What has happened.

    def facts(self, most=1000):
        return self.do("facts", most=most)

    def wait(self, test, wait=10, what="that"):
        """Waits until `test(facts)` is true, and returns the facts."""
        ends = time.monotonic() + wait
        while True:
            facts = self.facts()
            if test(facts):
                return facts
            if time.monotonic() > ends:
                raise VpndError(f"waited {wait} s for {what} in vain")
            time.sleep(0.05)


# Riseup's places with their countries and time zones, and the names of some countries.
PLACES = {"Amsterdam": ("NL", "+2"), "Miami": ("US", "-4"), "Montreal": ("CA", "-4"), "New York City": ("US", "-4"), "Paris": ("FR", "+2"), "Seattle": ("US", "-7")}
COUNTRIES = {"DE": "Germany", "FR": "France", "GB": "United Kingdom", "JP": "Japan", "KR": "Korea Republic of", "NL": "Netherlands", "SE": "Sweden", "TH": "Thailand", "US": "United States"}


class Free:
    """The free services on loopback: OpenVPN servers like Riseup's gateways and like the relays
    of VPN Gate, and in `folder`/free the lists that tell where they are, as src/free.kry
    reads them when KNET_TEST names the folder: eip-service.json, cert, ca.crt, vpngate.csv.

        with Free(folder, riseup=["Paris", "Paris", ("Miami", dict(ping=1))],
                  vpngate=["JP", ("KR", dict(user="vpn:vpn", speed=9_000_000))], names=NAMES) as free:
            free.riseup[2].trouble("both", silent=True)
            free.write(riseup=free.riseup[:2])        # the third one is no longer on the list

    Every server is a `Vpnd`. The gateways come in at 127.77.101.1 and so on and leave from
    127.77.201.1 and so on, the relays at 127.77.102.x and from 127.77.202.x. Options hold for
    all, those beside a place only there. In the list of the relays a place may also have
    speed (bit/s), ping (ms), sessions, score, and university=True for the project's own. So the
    option `ping` of a relay's server can only be given for all."""

    LISTED = {"speed": 100_000_000, "ping": 20, "sessions": 5, "score": 1_000_000, "university": False}

    def __init__(self, folder, riseup=(), vpngate=(), **options):
        self.folder = Path(folder) / "free"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.riseup, self.vpngate = [], []
        self._keys = tempfile.TemporaryDirectory(prefix="vpnd-")
        self._pki = {}
        try:
            for number, (kind, places) in enumerate((("riseup", riseup), ("vpngate", vpngate)), 1):
                if kind == "vpngate" and not places:
                    continue
                # All gateways of a service share an authority and the client's certificate.
                pki = self._pki[kind] = Path(self._keys.name) / kind
                done = subprocess.run([program(), "pki", pki, "--preset", kind], capture_output=True, text=True, creationflags=NO_WINDOW)
                if done.returncode:
                    raise VpndError(done.stderr.strip())
                for at, place in enumerate(places, 1):
                    place, more = (place, {}) if isinstance(place, str) else place
                    # Only the list of the relays says such things; at a gateway `ping` is the option.
                    says = self.LISTED if kind == "vpngate" else {}
                    listed = {name: more.get(name, usual) for name, usual in says.items()}
                    more = {**options, **{name: value for name, value in more.items() if name not in says}}
                    if kind == "vpngate":
                        more.setdefault("proto", "tcp")
                    server = Vpnd.ovpn(kind, address=f"127.77.{100 + number}.{at}", exit=f"127.77.{200 + number}.{at}", pki=pki, **more)
                    server.place, server.listed = place, listed
                    getattr(self, kind).append(server)
            self.write()
        except BaseException:
            self.close()
            raise

    def write(self, riseup=None, vpngate=None):
        """Writes the lists, with all servers or only with these."""
        riseup = self.riseup if riseup is None else riseup
        vpngate = self.vpngate if vpngate is None else vpngate
        ours = self._pki["riseup"]
        self._put("ca.crt", (ours / "ca.crt").read_text())
        self._put("cert", (ours / "client.key").read_text() + (ours / "client.crt").read_text())
        self._put("eip-service.json", gateways_json(riseup))
        self._put("vpngate.csv", relays_csv(vpngate))

    def _put(self, name, text):
        new = self.folder / (name + ".new")
        new.write_text(text, encoding="utf-8", newline="")
        os.replace(new, self.folder / name)

    def close(self):
        for server in self.riseup + self.vpngate:
            server.close()
        self._keys.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def gateways_json(servers):
    """The list of Riseup's gateways: https://api.black.riseup.net/3/config/eip-service.json"""
    gateways = []
    for number, server in enumerate(servers, 1):
        protocols = sorted({listen.split(":")[0] for listen in server.ready["listen"]})
        transport = [{"ports": [str(server.port)], "protocols": protocols, "type": "openvpn"}]
        gateways.append({
            "capabilities": {"adblock": False, "filter_dns": False, "limited": False, "transport": transport},
            "host": f"vpn{number:02}-{server.place[:3].lower()}.vpnd.test", "ip_address": server.address, "location": server.place,
        })
    locations = {name: {"country_code": code, "hemisphere": "N", "name": name, "timezone": zone} for name, (code, zone) in PLACES.items()}
    settings = {
        "auth": "SHA512", "cipher": "AES-256-GCM", "data-ciphers": "AES-256-GCM", "dev": "tun", "float": "", "keepalive": "10 30", "key-direction": "1", "nobind": True, "persist-key": True,
        "rcvbuf": "0", "sndbuf": "0", "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384", "tls-version-min": "1.2", "verb": "3",
    }
    return json.dumps({"gateways": gateways, "locations": locations, "openvpn_configuration": settings, "serial": 3, "version": 3}, separators=(",", ":")) + "\n"


def relays_csv(servers):
    """The list of VPN Gate's relays: https://www.vpngate.net/api/iphone/"""
    head = "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
    lines = ["*vpn_servers", head]
    for number, server in enumerate(servers, 1):
        listed = server.listed
        operator = "Pretender_ Japan. Academic Use Only." if listed["university"] else f"DESKTOP-{number}'s owner"
        file = base64.b64encode(server.conf().encode()).decode()
        cells = [f"vpn{718892000 + number}", server.address, listed["score"], listed["ping"], listed["speed"], COUNTRIES.get(server.place, server.place), server.place,
                 listed["sessions"], 363498474, 182820, 11515767877492, "2weeks", operator, "", file]
        lines.append(",".join(map(str, cells)))
    return "\r\n".join(lines + ["*"]) + "\r\n"
