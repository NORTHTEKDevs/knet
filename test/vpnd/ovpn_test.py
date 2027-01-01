# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The OpenVPN server against a client that shares nothing with it (ovpn_client.py), against the
one that was used to study the real servers (test/ovpn/ref_client.py), and, for what needs a TCP
behind the client, against vpnc."""
import base64
import csv
import io
import json
import ssl
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

from check import check, finish, together
from client import Client
from ovpn_client import DATA_V2, Ovpn, ip4, u32
from testsite import TcpSite, UdpSite, closed_port, sha256
from vpnd import Free, Vpnd, VpndError

NAMES = {"site.test": "127.77.1.5"}
BYTES = bytes(range(256)) * 6


def works(client, echo, exit="127.77.200.1"):
    """A name, an echo request, and datagrams of several sizes go through the tunnel."""
    named = client.name("site.test") == ["127.77.1.5"]
    pinged = client.ping(echo.ip) is not None
    sizes = [size for size in (0, 1, 15, 16, 500, 1400) if client.udp(echo.ip, echo.port, BYTES[:size]) == exit.encode() + b"|" + BYTES[:size]]
    return named and pinged and len(sizes) == 6 or [named, pinged, sizes, client.bad[:5], client.ended]


def fails(client, wait=6):
    """The error with which a client does not get through."""
    try:
        client.start(wait)
    except Exception as error:
        return error
    finally:
        client.close()
    return None


def riseup():
    """The preset that is used when nothing is said looks like a gateway of Riseup."""
    with Vpnd.ovpn(names=NAMES, exit="127.77.202.1") as server, UdpSite("127.77.5.1") as echo:
        check(server.ready["listen"] == [f"udp:127.0.0.1:{server.port}", f"tcp:127.0.0.1:{server.port}"], "UDP and TCP on one port", server.ready["listen"])
        for number, proto in enumerate(("udp", "tcp")):
            with Ovpn(server.profile(proto)) as client:
                client.start()
                check((client.tls, client.suite) == ("TLSv1.3", "TLS_AES_256_GCM_SHA384") and client.took < 2, f"up over {proto} after {client.took * 1000:.0f} ms", client.tls, client.suite)
                wanted = ["redirect-gateway def1 ipv6", "dhcp-option DNS 10.42.0.1", "ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1", "topology subnet", "ping 10", "ping-restart 30", "ifconfig 10.42.0.2 255.255.248.0", "peer-id 0", "cipher AES-256-GCM"]
                check(client.pushed == wanted, "it pushes what Riseup's do", client.pushed)
                check(works(client, echo, "127.77.202.1") is True, "names, echoes and datagrams go through", works(client, echo, "127.77.202.1"))
                check(client.version == 2 and not client.bad, "packets with the number of the client", client.bad)
                check(client.udp(echo.ip, closed_port(), b"?") == (3, 3), "a closed UDP port gives an ICMP error")
                check(client.ping("10.42.0.1") is not None and client.ping("8.8.8.8", 0.3) is None, "the gateway answers, an address outside does not")
                facts = server.facts()
                known = facts["clients"][0]
                check(len(facts["clients"]) == 1 and known["up"] and known["address"] == client.ip and known["cipher"] == "AES-256-GCM" and known["data"] == "v2" and known["derivation"] == "prf" and known["tls"] == "TLS 1.3", "the facts tell of the client", known)
                check(known["name"].startswith("UNLIMITED") and known["info"]["IV_PLAT"] == "test" and known["from"].startswith(proto), "and who it is", known["name"], known["info"])
            if proto == "udp":
                check(server.wait(lambda facts: facts["exits"] == 1 and not facts["clients"], what="the exit notice"), "a client that leaves is gone")
            else:
                server.wait(lambda facts: not facts["clients"], what="the end of the connection")
                check(server.facts()["events"][-1]["why"] == "connection closed", "one whose connection ends too")


def vpngate():
    """The other preset looks like a relay of VPN Gate."""
    with Vpnd.ovpn("vpngate", user="vpn:vpn", names=NAMES) as server, UdpSite("127.77.5.2") as echo:
        text = server.profile("tcp")
        check(text.count("\r\n") == text.count("\n") > 100 and "\ncipher AES-128-CBC\r\n" in text and "\nauth-user-pass\r\n" in text, "a file like theirs")
        for proto in ("tcp", "udp"):
            check(str(fails(Ovpn(server.profile(proto), user=("vpn", "wrong")))) == "AUTH_FAILED", f"a wrong password is AUTH_FAILED over {proto}")
            with Ovpn(server.profile(proto), user=("vpn", "vpn")) as client:
                client.start()
                here = client.ip.rsplit(".", 1)
                other = f"{here[0]}.{int(here[1]) + 1}"
                wanted = ["ping 3", "ping-restart 10", f"ifconfig {client.ip} {other}", "dhcp-option DNS 10.211.254.254", "dhcp-option DNS 8.8.8.8", f"route-gateway {other}"]
                check(client.pushed == wanted, "it pushes what theirs do", client.pushed)
                check(works(client, echo) is True and client.version == 1, "packets without a number", client.bad)
                check(client.ping(other) is not None and client.name("site.test", "8.8.8.8") == ["127.77.1.5"], "the other end and the second name server answer")
                known = server.facts()["clients"][-1]
                check((known["cipher"], known["data"], known["user"], known["name"]) == ("AES-128-CBC", "v1", "vpn", "vpnd test client"), "a certificate of version 1 is good enough", known)
        check(server.facts()["auth_failed"] == 2, "the failures are counted")
    with Vpnd.ovpn("vpngate") as server, Ovpn(server.profile("tcp"), cert=False) as client:
        client.start()
        check(client.ping("10.211.0.2") is not None and server.facts()["clients"][0]["name"] == "", "and so is none")


def studied():
    """The client that works with the real servers works with these."""
    sys.path.append(str(Path(__file__).resolve().parents[1] / "ovpn"))
    import ref_client

    for preset, user, cipher, digest, level in (("riseup", None, "AES-256-GCM", "SHA512", None), ("vpngate", ("vpn", "vpn"), "AES-128-CBC", "SHA1", 0)):
        with Vpnd.ovpn(preset, names=NAMES, user=user and ":".join(user)) as server:
            for stream in (False, True):
                client = ref_client.Ovpn("127.0.0.1", server.port, stream, *(server.ready[name] for name in ("ca", "cert", "key")), cipher, digest, cipher, user=user, seclevel=level)
                client.start()
                answer = ref_client.dns(client, client.opt["dhcp-option"][0].split()[1], "site.test")[0]
                check(answer == ["127.77.1.5"] and client.tls[0] == "TLSv1.3", f"the study client gets through {preset} over {'TCP' if stream else 'UDP'}", answer, client.tls, client.push)
                client.bye()
            server.wait(lambda facts: facts["exits"] >= 1 and not facts["clients"], what="the exit message")


def tunnel():
    """TCP through it, from a client with a TCP of its own."""

    def one(what, site, options):
        with Vpnd.ovpn(names=NAMES, exit="127.77.203.1", dot=["1.1.1.1"], **options) as server, Client(server.conf(), *filter(None, server.login())) as client:
            client.wait_up()
            seen = client.who(site.ip, site.port)
            if not check(seen == "127.77.203.1", f"{what}: a site sees the exit address", seen, client.seen()):
                return
            for count in (1, 5_000_000):
                got, sent = client.get(site.ip, site.port, count), client.put(site.ip, site.port, count)
                check(got["sha256"] == sent["answer"] == sha256(count), f"{what}: {count} bytes down and up", got, sent)
            check(client.tcp(site.ip, closed_port(site.ip)) == "refused" and client.tcp("203.0.113.9", 443) == "unreachable", f"{what}: refused is refused, unreachable is unreachable")
            dns, ca = server.ready["dns"][0], server.ready["dot"]["ca"]
            found = [client.name("site.test", server=dns), client.name("site.test", server=dns, over="tcp"), client.name("site.test", server="1.1.1.1", over="tls", ca=ca)]
            check(found == [["127.77.1.5"]] * 3, f"{what}: names over UDP, TCP and TLS", found)
            facts = server.facts()
            check(1300 < facts["down"]["largest"] <= 1464 or "tcp" in what, f"{what}: packets fit into 1492 bytes", facts["down"]["largest"])
            if "net6" in options:
                check(client.who("fd77::7f4d:605", site.port) == "127.77.203.1", f"{what}: a site over IPv6")
            # New keys from both sides while bytes flow.
            results = []
            threads = [threading.Thread(target=lambda: results.append(client.get(site.ip, site.port, 40_000_000)["sha256"])), threading.Thread(target=lambda: results.append(client.put(site.ip, site.port, 20_000_000)["answer"]))]
            [thread.start() for thread in threads]
            while any(thread.is_alive() for thread in threads):
                server.renegotiate()
                time.sleep(0.15)
                client.command("handshake")
                time.sleep(0.15)
            [thread.join() for thread in threads]
            facts, seen = server.facts(), client.seen()
            check(sorted(results) == sorted([sha256(40_000_000), sha256(20_000_000)]), f"{what}: every byte right while keys change", results)
            check(facts["clients"][0]["handshakes"] >= 3 and facts["bad_packets"] == 0 and seen["broken"] == 0, f"{what}: with no packet lost over it", facts["clients"][0]["handshakes"], facts["bad_packets"], seen)
            server.trouble(delay=50, loss=0.01)
            got, sent = client.get(site.ip, site.port, 500_000), client.put(site.ip, site.port, 200_000)
            check(got["sha256"] == sha256(500_000) and sent["answer"] == sha256(200_000) and got["seconds"] > 0.3, f"{what}: 100 ms and 1% lost, every byte right", got, sent)

    ways = [
        ("riseup udp", dict(proto="udp")),
        ("riseup tcp", dict(proto="tcp")),
        ("vpngate tcp", dict(preset="vpngate", proto="tcp", user="vpn:vpn")),
        ("modern udp", dict(preset="modern", proto="udp", net6="fd42:8::/64", control="tls-crypt")),
    ]
    with TcpSite("127.77.6.5") as site:
        together(*[lambda what=what, options=options: one(what, site, options) for what, options in ways])


def lists():
    """The lists that tell knet of the free servers, and that the servers are where they say."""
    relays = ["JP", ("KR", dict(proto="udp", speed=7_000_000, university=True, user="vpn:vpn"))]
    with tempfile.TemporaryDirectory() as folder, UdpSite("127.77.5.8") as echo, Free(folder, riseup=["Paris", ("Miami", dict(ping=1))], vpngate=relays, names=NAMES) as free:
        text = {file: (Path(folder) / "free" / file).read_bytes().decode() for file in ("eip-service.json", "cert", "ca.crt", "vpngate.csv")}
        config = json.loads(text["eip-service.json"])
        places = [(gateway["ip_address"], gateway["location"], config["locations"][gateway["location"]]["country_code"]) for gateway in config["gateways"]]
        check(places == [("127.77.101.1", "Paris", "FR"), ("127.77.101.2", "Miami", "US")], "Riseup's list", places)
        key, cert = text["cert"].split("-----BEGIN CERTIFICATE-----")
        check(key.startswith("-----BEGIN RSA PRIVATE KEY-----"), "a key and a certificate")
        settings = config["openvpn_configuration"]
        for number, gateway in enumerate(config["gateways"], 1):
            way = gateway["capabilities"]["transport"][0]
            for proto in way["protocols"]:
                conf = f"remote {gateway['ip_address']} {way['ports'][0]}\nproto {proto}\ncipher {settings['cipher']}\nauth {settings['auth']}\n<ca>\n{text['ca.crt']}</ca>\n<cert>\n-----BEGIN CERTIFICATE-----{cert}</cert>\n<key>\n{key}</key>\n"
                with Ovpn(conf) as client:
                    client.start()
                    check(works(client, echo, f"127.77.201.{number}") is True, f"the gateway in {gateway['location']} over {proto}", client.bad)
                    wanted = {"Paris": ["10"], "Miami": ["1"]}[gateway["location"]]
                    check(client.options.get("ping") == wanted, f"which pings every {wanted[0]} s, as said beside its place", client.pushed)
        lines = text["vpngate.csv"].split("\r\n")
        check(lines[0] == "*vpn_servers" and lines[1].startswith("#HostName,IP,Score,") and lines[-2:] == ["*", ""], "VPN Gate's list", lines[0], lines[-2:])
        rows = list(csv.DictReader(io.StringIO("\n".join([lines[1][1:]] + lines[2:-2]))))
        check([(row["CountryShort"], row["Speed"], "Academic Use Only" in row["Operator"]) for row in rows] == [("JP", "100000000", False), ("KR", "7000000", True)], "with what is said of each relay")
        for number, row in enumerate(rows, 1):
            with Ovpn(base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode(), user=("vpn", "vpn")) as client:
                client.start()
                check(client.host == row["IP"] and client.server_name == "opengw.net" and works(client, echo, f"127.77.202.{number}") is True, f"the relay in {row['CountryLong']}", client.bad)
        free.write(riseup=free.riseup[1:], vpngate=[])
        config = json.loads((Path(folder) / "free" / "eip-service.json").read_text())
        check([gateway["location"] for gateway in config["gateways"]] == ["Miami"], "a list can change")


def modern():
    """OpenVPN 2.6 as it is: TLS gives the keys, tls-crypt with keys of its own, EXIT in words."""
    with Vpnd.ovpn("modern", names=NAMES, control="tls-crypt-v2") as server, UdpSite("127.77.5.3") as echo:
        with Ovpn(server.profile(), proto=Ovpn.MODERN | 4) as client:
            client.start()
            check(client.options["protocol-flags"] == ["cc-exit tls-ekm dyn-tls-crypt"] and client.options["tun-mtu"] == ["1500"], "it pushes what 2.6 does", client.pushed)
            check(client.messages[0].startswith("PUSH_REPLY") and works(client, echo) is True, "without being asked", client.messages)
            check(client.flags == b"\0\1\0\2\0\1" and client.later is not None, "tls-crypt-v2 without keeping anything at first", client.flags)
            check(client.renegotiate() and server.renegotiate() == 1 and client.wait_renewed(2) and works(client, echo) is True, "new keys under the new protection", client.bad, client.ended)
            check(server.facts()["clients"][0]["later_wrap"], "which the server has too")
        server.wait(lambda facts: facts["exits"] == 1, what="the exit message")
        check(server.facts()["events"][-1]["how"] == "exit message", "it leaves with a message")
        with Ovpn(server.profile(), early=False) as client:
            client.start()
            check(client.options.get("protocol-flags") is None and client.ping("10.8.0.1") is not None, "a client of 2.5 is served as well", client.pushed)
    with Vpnd.ovpn("modern") as server:
        for ciphers, wanted in (("CHACHA20-POLY1305:AES-128-GCM", "AES-128-GCM"), ("CHACHA20-POLY1305", "CHACHA20-POLY1305"), (None, "AES-256-GCM")):
            with Ovpn(server.profile(), ciphers=ciphers) as client:
                client.start()
                check(client.cipher == wanted and client.ping("10.8.0.1") is not None and ("cipher" in client.options) == (ciphers is not None), f"of {ciphers} it takes {wanted}", client.pushed)
        with Ovpn(server.profile().replace("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "cipher AES-256-CBC"), ciphers=None) as client:
            client.start()
            check(client.ping("10.8.0.1") is not None and server.facts()["clients"][-1]["cipher"] == "AES-256-CBC", "an old client is served with the old cipher")
        error = fails(Ovpn(server.profile(), ciphers="BF-CBC"))
        check("cipher negotiation failed" in str(error), "nothing in common is AUTH_FAILED", repr(error))


# Cipher, digest, data packets with or without number, carrier, TLS, control channel, derivation,
# compression.
KINDS = [
    ("AES-256-GCM", "SHA512", 2, "udp", "1.3", "plain", "prf", "none"),
    ("AES-256-GCM", "SHA256", 2, "tcp", "1.3", "tls-crypt", "ekm", "none"),
    ("AES-128-GCM", "SHA256", 2, "udp", "1.2", "tls-auth", "ekm", "none"),
    ("AES-128-GCM", "SHA1", 1, "tcp", "1.2", "plain", "prf", "lzo-no"),
    ("AES-192-GCM", "SHA1", 1, "udp", "1.3", "tls-crypt", "prf", "stub"),
    ("CHACHA20-POLY1305", "SHA256", 2, "udp", "1.3", "tls-crypt-v2", "flags", "none"),
    ("CHACHA20-POLY1305", "SHA512", 1, "tcp", "1.2", "tls-crypt-v2", "flags", "stub-v2"),
    ("AES-128-CBC", "SHA1", 1, "tcp", "1.3", "plain", "prf", "none"),
    ("AES-128-CBC", "SHA1", 2, "udp", "1.2", "tls-auth", "prf", "lzo-no"),
    ("AES-256-CBC", "SHA256", 2, "udp", "1.3", "tls-crypt", "ekm", "none"),
    ("AES-256-CBC", "SHA256", 1, "tcp", "1.2", "tls-auth", "flags", "stub"),
    ("AES-192-CBC", "SHA384", 2, "udp", "1.3", "plain", "flags", "stub-v2"),
]


def kinds():
    def one(cipher, digest, data, proto, tls, control, derivation, comp):
        what = f"{cipher} {digest} v{data} {proto} TLS {tls} {control} {derivation} {comp}"
        options = dict(ciphers=cipher, auth=digest, v1=data == 1, tls=tls, control=control, derivation=derivation, comp=comp, names=NAMES)
        says = {"prf": 2, "ekm": 2 | 8, "flags": Ovpn.MODERN}[derivation]
        with Vpnd.ovpn(**options) as server, Ovpn(server.profile(proto), proto=says) as client:
            client.start()
            good = works(client, echo)
            known = server.facts()["clients"][0]
            seen = (known["cipher"], known["data"], known["derivation"], known["tls"], client.version, client.tls[-3:])
            check(good is True and seen == (cipher, f"v{data}", "prf" if derivation == "prf" else "tls-ekm", f"TLS {tls}", data, tls), what, good, seen)
            renewed = client.renegotiate() and server.renegotiate() == 1 and client.wait_renewed(2)
            check(renewed and works(client, echo) is True and not client.bad, f"  and with new keys ({cipher} {digest} {proto})", renewed, client.bad, client.ended)

    with UdpSite("127.77.5.4") as echo:
        together(*[lambda kind=kind: one(*kind) for kind in KINDS])


def renewals():
    """New keys again and again while packets flow."""
    with Vpnd.ovpn(reneg=0.4) as server, UdpSite("127.77.5.5") as echo, Ovpn(server.profile()) as client:
        client.start()
        numbers, back, used = 0, set(), set()
        ends = time.monotonic() + 15
        while client.renewed < 9 and time.monotonic() < ends:
            client.send(ip4(client.ip, echo.ip, 17, struct.pack(">HHHH", 4000, echo.port, 12, 0) + u32.pack(numbers)))
            numbers += 1
            packet = client.wait_packet(lambda p: p[9] == 17, 0.02)
            if packet:
                back.add(packet[-4:])
                used.add(client.received_with)
        while packet := client.wait_packet(lambda p: p[9] == 17, 0.3):
            back.add(packet[-4:])
        check(client.renewed >= 9 and used == set(range(8)), "after key 7 comes key 1", client.renewed, used)
        check(len(back) == numbers > 50 and not client.bad, "no packet is lost over it", len(back), numbers, client.bad)
        facts = server.facts()
        check(facts["renegotiations"] >= 9 and facts["handshakes"] == facts["renegotiations"] + 1 and facts["bad_packets"] == 0, "and the server counts them", facts["renegotiations"], facts["handshakes"], facts["bad_packets"])
    with Vpnd.ovpn(key_switch=0.7) as server, Ovpn(server.profile()) as client:
        client.start()
        client.renegotiate()
        client.ping("10.42.0.1")
        before = client.received_with
        time.sleep(0.8)
        client.ping("10.42.0.1")
        check((before, client.received_with) == (0, 1) and not client.bad, "a server can go on with the old key for a while", before, client.received_with)
    with Vpnd.ovpn() as server, Ovpn(server.profile()) as client:
        client.start()
        client.mute = True
        client.renegotiate()
        client.ping("10.42.0.1")
        before = client.received_with
        client.mute = False
        ends = time.monotonic() + 8
        while client.received_with == 0 and time.monotonic() < ends:
            client.ping("10.42.0.1")
            time.sleep(0.1)
        check((before, client.received_with) == (0, 1) and not client.bad, "it does so anyway until it knows that the client has the new one", before, client.received_with, client.bad)


def words():
    """What a server can say to its clients."""
    with Vpnd.ovpn(user=["ann:one", "bob:two"], token=True) as server:
        with Ovpn(server.profile(), user=("ann", "one")) as client:
            client.start()
            token = client.options["auth-token"][0]
            check(token.startswith("SESS_ID_AT_") and client.renegotiate() and client.ping("10.42.0.1") is not None, "a token is as good as a password")
            client.user = ("ann", "nothing")
            client.renegotiate(2)
            check(str(client.wait_ended()) == "AUTH_FAILED", "a wrong one is not", client.ended)
        server.auth_failed("Come back tomorrow")
        check(str(fails(Ovpn(server.profile("tcp"), user=("bob", "two")))) == "AUTH_FAILED,Come back tomorrow", "AUTH_FAILED with a text")
        server.auth_failed(on=False)
        with Ovpn(server.profile(), user=("bob", "two")) as client:
            client.start()
            check(server.say("INFO,hello") >= 1, "it says something")
            time.sleep(0.2)
            check(client.messages[-1] == "INFO,hello" and not client.ended, "and the client hears it", client.messages)
            server.auth_failed("Enough", now=True)
            check(str(client.wait_ended()) == "AUTH_FAILED,Enough", "AUTH_FAILED in the middle")
            server.auth_failed(on=False)
        for word, wanted in ((server.restart, "RESTART"), (server.halt, "HALT")):
            for text in ("", "because"):
                with Ovpn(server.profile("tcp" if text else "udp"), user=("bob", "two")) as client:
                    client.start()
                    told = word(text)
                    check(told >= 1 and str(client.wait_ended()) == wanted + (text and "," + text), f"{wanted} {text}", told, client.ended)
        server.push(add=[f"route 10.{number}.0.0 255.255.0.0" for number in range(100)] + ["block-ipv6"], drop=["redirect-gateway", "dhcp-option DNS"])
        with Ovpn(server.profile(), user=("ann", "one")) as client:
            client.start()
            check(len(client.options["route"]) == 100 and "block-ipv6" in client.options and "redirect-gateway" not in client.options and "dhcp-option" not in client.options, "more options and fewer", client.pushed[:5])
            check(len(client.messages) > 2 and client.messages[0].endswith("push-continuation 2"), "much is pushed in several messages", len(client.messages))


def certificates():
    """A server that is not the right one."""
    with Vpnd.ovpn() as server:
        for look, wanted in (("other", "verify failed"), ("client", "purpose"), ("expired", "expired"), ("early", "not yet valid"), ("name", "somebody-else.test"), ("stolen", "signature")):
            server.certificate(look)
            error = fails(Ovpn(server.profile("tcp" if look in ("client", "early") else "udp")))
            check(isinstance(error, ssl.SSLError) and wanted in str(error).lower(), f"certificate: {look}", repr(error))
        failed = [event["error"] for event in server.facts()["events"] if event["what"] == "tls_failed"]
        check(len(failed) == 5 and all("alert" in error for error in failed), "the server hears why", failed)
        server.certificate("good")
        with Ovpn(server.profile(), tls="1.2") as client:
            client.start()
            check(client.ping("10.42.0.1") is not None, "and it can be good again")
        error = fails(Ovpn(server.profile(), cert=False))
        check(isinstance(error, ssl.SSLError) and "certificate required" in str(error).lower(), "a client without a certificate is turned away", repr(error))
        with Vpnd.ovpn() as other:
            mixed = server.profile().replace(server.ready["cert"], other.ready["cert"]).replace(server.ready["key"], other.ready["key"])
            error = fails(Ovpn(mixed))
            check(isinstance(error, ssl.SSLError), "and one with another service's", repr(error))
        try:
            server.do("certificate", **{"is": "golden"})
            check(False, "an unknown look is an error")
        except VpndError as error:
            check("stolen" in str(error), "an unknown look is an error")


def sessions():
    """Clients that are refused, forgotten, silent, or somewhere else."""
    with Vpnd.ovpn(ping=1, ping_restart=2, max_clients=3) as server, UdpSite("127.77.5.6") as echo:
        server.refuse()
        error = fails(Ovpn(server.profile()), 1.5)
        check(str(error) == "no answer at all" and server.facts()["refused"] >= 2, "refused over UDP: silence", repr(error))
        error = fails(Ovpn(server.profile("tcp")), 1.5)
        check(isinstance(error, ConnectionError), "refused over TCP: the connection ends", repr(error))
        server.refuse(False)
        server.first_only()
        for proto in ("udp", "tcp"):
            error = fails(Ovpn(server.profile(proto)), 1.5)
            check(str(error) == "stuck in tls", f"only the first packet is answered over {proto}", repr(error))
        check(not server.facts()["clients"], "and no session comes of it")
        server.first_only(False)

        client = Ovpn(server.profile(), exit_notice=False).start()
        since = len(client.bad)
        time.sleep(1.4)
        check(client.pings >= 1 and server.facts()["clients"][0]["pings_out"] >= 1, "the server pings when it is quiet", client.pings)
        address = client.ip
        client.open(("127.0.0.1", 0))
        check(client.ping("10.42.0.1") is not None and [event["what"] for event in server.facts()["events"]].count("moved") == 1, "a client that has moved is followed")
        server.first_only()
        check(client.ping("10.42.0.1", 0.4) is None, "only first packets, so a session is stuck")
        server.first_only(False)
        check(client.ping("10.42.0.1") is not None and len(client.bad) == since, "until they are all answered")

        before = server.facts()
        packet = client.seal(ip4(client.ip, echo.ip, 17, struct.pack(">HHHH", 4000, echo.port, 12, 0) + b"once"))
        broken = bytearray(client.seal(b"never"))
        broken[-1] ^= 1
        for data in (packet, packet, bytes(broken), bytes([DATA_V2 << 3, 0, 0, 99]) + bytes(40), b"\xff\xff", bytes([0x20]) + bytes(20)):
            client._raw(data)
        client.send(ip4("10.42.0.77", echo.ip, 17, struct.pack(">HHHH", 4000, echo.port, 12, 0) + b"fake"))
        client.ping("10.42.0.1")
        facts = server.wait(lambda facts: echo.arrived and facts["bad_source"], what="the good packet")
        check(echo.arrived == [b"once"] and facts["bad_packets"] - before["bad_packets"] == 5 and facts["bad_source"] == 1, "twice, damaged, for nobody, nonsense, from somebody else: all thrown away", echo.arrived, facts["bad_packets"] - before["bad_packets"], facts["bad_source"])

        with client.lock:
            client.stopped = True
        began = time.monotonic()
        server.wait(lambda facts: not facts["clients"], 8, "the end of a silent client")
        check(3 < time.monotonic() - began < 6 and server.facts()["events"][-1]["why"] == "silent for too long", "who says nothing for twice ping-restart is forgotten", time.monotonic() - began)
        client.close()

        for proto in ("udp", "tcp"):
            client = Ovpn(server.profile(proto), exit_notice=False).start()
            server.forget()
            if proto == "udp":
                check(client.ping("10.42.0.1", 0.5) is None and not client.ended, "forgotten over UDP: silence")
            else:
                check(isinstance(client.wait_ended(2), ConnectionError), "forgotten over TCP: the connection ends", client.ended)
            client.close()
            with Ovpn(server.profile(proto)) as client:
                client.start()
                check(client.ip == address, "a new session gets the same address", client.ip, address)
        server.fresh()
        with Ovpn(server.profile()) as client:
            client.start()
            check(client.ip != address, "or a new one if so asked", client.ip)
        server.wait(lambda facts: not facts["clients"], what="the exit notice")

        clients = [Ovpn(server.profile(proto)).start() for proto in ("udp", "tcp", "udp")]
        check(len({client.ip for client in clients}) == 3 and all(client.ping("10.42.0.1") is not None for client in clients), "three clients at once")
        check(str(fails(Ovpn(server.profile()), 1.2)) == "no answer at all", "a fourth would be one too many")
        [client.close() for client in clients]


def rough():
    """The handshake and the data over a bad way."""
    with Vpnd.ovpn() as server, UdpSite("127.77.5.7") as echo:
        server.trouble(loss=0.25, dup=0.2, reorder=0.2, reorder_ms=30, seed=3)
        clients = [Ovpn(server.profile()) for _ in range(4)]
        for client in clients:
            client.begin()
        for client in clients:
            client.wait_up(25)
        check(True, "a quarter lost, a fifth twice, a fifth late: all four come up, after " + ", ".join(f"{client.took:.1f}" for client in clients) + " s")
        lost = server.facts()["down"]["lost"]
        check(lost > 3, "though packets were lost", lost)
        server.calm()
        [client.close() for client in clients]

        with Ovpn(server.profile("tcp")) as client:
            client.start()

            def flood(count):
                times, got, sent = [], [], {}
                for number in range(count):
                    sent[number] = time.monotonic()
                    client.send(ip4(client.ip, echo.ip, 17, struct.pack(">HHHH", 4000, echo.port, 12, 0) + u32.pack(number)))
                    if number % 10 == 9:
                        time.sleep(0.01)
                while len(got) < count and (packet := client.wait_packet(lambda p: p[9] == 17, 2)):
                    got.append(u32.unpack(packet[-4:])[0])
                    times.append(time.monotonic() - sent[got[-1]])
                return got, times

            server.trouble("down", loss=0.02, seed=5)
            got, times = flood(400)
            check(got == list(range(400)) and max(times) > 0.2 and not client.bad, "over TCP what is lost comes late, and in order", len(got), max(times), client.bad)
            server.trouble(silent=True)
            threading.Timer(0.6, server.calm).start()
            began = time.monotonic()
            answered, took = client.ping("10.42.0.1", 5), time.monotonic() - began
            check(answered and 0.55 < took < 2.5 and not client.bad, "silence holds it back until it ends", answered, took, client.bad)


if __name__ == "__main__":
    groups = [(riseup, vpngate, modern, renewals, words), (certificates, sessions, rough, kinds), (studied, lists), (tunnel,)]
    for group in groups:
        together(*[test for test in group if not sys.argv[1:] or test.__name__ in sys.argv[1:]])
    finish("OpenVPN")
