# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The WireGuard server against a client of BoringTun and smoltcp."""
import socket
import time

from check import check, finish, near, together
from client import Client
from testsite import TcpSite, UdpSite, closed_port, sha256
from vpnd import Vpnd, VpndError

NAMES = {"site.test": "127.77.1.5", "*.wild.test": ["127.77.1.6", "127.77.1.7"], "six.test": "fd77::1.2.3.4", "alias.test": {"cname": "site.test"}, "broken.test": {"rcode": "servfail"}}


def basics():
    with Vpnd.wg(names=NAMES, exit="127.77.201.1") as server, TcpSite() as site, UdpSite() as echo, Client(server.conf()) as client:
        client.wait_up()
        check(server.ready["listen"][0].startswith("udp:127.0.0.1:"), "it listens on loopback")
        check(client.who(site.ip, site.port) == "127.77.201.1", "a site sees the exit address")
        check(client.ping("10.42.0.1") is not None, "the gateway answers an echo request")
        check(client.ping("127.77.1.5") is not None, "a site answers an echo request")
        check(client.ping("8.8.8.8", 300) is None, "an address outside does not answer")

        for count in (0, 1, 1400, 1_000_000, 8_000_000):
            got = client.get(site.ip, site.port, count)
            check(got["bytes"] == count and got["sha256"] == sha256(count), f"{count} bytes come down whole", got)
        for count in (1, 8_000_000):
            sent = client.put(site.ip, site.port, count)
            check(sent["answer"] == sent["sha256"] == sha256(count), f"{count} bytes go up whole", sent)

        began = time.monotonic()
        check(client.tcp(site.ip, closed_port()) == "refused" and time.monotonic() - began < 0.5, "a closed port is refused at once")
        check(client.tcp("203.0.113.9", 443) == "unreachable", "an address outside is unreachable")
        server.way("8.8.4.4", "refuse")
        check(client.tcp("8.8.4.4", 443) == "refused", "it is refused if so asked")
        server.way("127.77.1.9", "silent")
        began = time.monotonic()
        with client._open("T 127.77.1.9 80") as sock:
            sock.settimeout(1.5)
            try:
                word = sock.recv(9)
            except TimeoutError:
                word = b"nothing"
        check(word == b"nothing", "silence is silence", word)
        server.map("1.1.1.1:853", site.at)
        check(client.who("1.1.1.1", 853) == "127.77.201.1", "an address outside can stand for a site")

        for over in ("udp", "tcp"):
            check(client.name("site.test", over=over) == ["127.77.1.5"], f"a name over {over}")
            check(sorted(client.name("a.b.wild.test", over=over)) == ["127.77.1.6", "127.77.1.7"], f"a name under a star over {over}")
            check(client.name("nowhere.test", over=over) == "NXDOMAIN", f"no such name over {over}")
        check(client.name("alias.test") == ["127.77.1.5"], "a name that is another's")
        check(client.name("broken.test") == "SERVFAIL", "a name whose server fails")
        check(client.name("site.test", 28) == [], "a name without an IPv6 address")
        check(client.name("six.test", 28) == ["fd77::102:304"], "a name with an IPv6 address")
        server.names({"late.test": "127.77.1.8", "site.test": None})
        check(client.name("late.test") == ["127.77.1.8"] and client.name("site.test") == "NXDOMAIN", "names change while it runs")

        with client.udp(echo.ip, echo.port) as flow:
            for size in (0, 1, 1392, 4000):
                data = bytes(range(256)) * 16
                flow.send(data[:size])
                check(flow.receive() == b"127.77.201.1|" + data[:size], f"a datagram of {size} bytes comes back")
        port = closed_port()
        with client.udp(site.ip, port) as flow:
            flow.send(b"?")
            time.sleep(0.4)
            check(f"3/3 from {site.ip} {site.ip}:{port}" in client.seen()["errors"], "a closed UDP port gives an ICMP error", client.seen()["errors"])

        sock = client.tcp(site.ip, site.port)
        sock.sendall(b"RESET\n")
        sock.settimeout(5)
        try:
            ended = sock.recv(1) == b""
        except ConnectionError:
            ended = True
        check(ended, "a reset of the site reaches the client")
        sock = client.tcp(site.ip, site.port)
        server.cut()
        sock.settimeout(5)
        try:
            ended = sock.recv(1) == b""
        except ConnectionError:
            ended = True
        check(ended, "cut ends open connections")

        facts = server.facts()
        to = [conn["to"] for conn in facts["tcp"]]
        check("203.0.113.9:443" in to and to.count(site.at) >= 8, "the facts tell the destinations", to)
        check(facts["names_total"] == len(facts["names"]) == 12 and facts["names"][0]["name"] == "site.test", "and the names asked", facts["names_total"])
        up = [conn["up"] for conn in facts["tcp"] if conn["up"] > 7_000_000]
        check(up == [8_000_012], "and the bytes of a connection", up)
        check(facts["bad_packets"] == facts["bad_source"] == 0 and facts["handshakes"] == 1, "and nothing odd")
        try:
            server.do("nonsense")
            check(False, "an unknown command is an error")
        except VpndError as error:
            check("nonsense" in str(error), "an unknown command is an error")


def several():
    """Four clients at once, with a preshared key, IPv6 and cookies."""
    with Vpnd.wg(clients=4, psk=True, net6="fd42::/64", cookies=True, names=NAMES) as server, TcpSite("127.77.2.5") as site:
        clients = [Client(server.conf(number)) for number in range(1, 5)]
        try:
            for client in clients:
                client.wait_up()
            check(all(client.seen()["cookies"] == 1 for client in clients), "a handshake without a cookie gets one")
            results = {}

            def fetch(number):
                results[number] = clients[number].get(site.ip, site.port, 3_000_000)["sha256"], clients[number].put(site.ip, site.port, 3_000_000)["answer"]

            together(*[lambda number=number: fetch(number) for number in range(4)])
            check(all(results[number] == (sha256(3_000_000),) * 2 for number in range(4)), "four clients at once, all bytes right")
            check(clients[0].who("fd77::7f4d:205", site.port) == "127.77.200.1", "a site over IPv6")
            check(clients[0].ping("fd42::1") is not None, "the gateway answers over IPv6")
            check(clients[0].tcp("2001:db8::1", 80) == "unreachable", "an IPv6 address outside is unreachable")
            facts = server.facts()
            check([client["up"] for client in facts["clients"]] == [True] * 4 and all(client["bytes_in"] > 3_000_000 for client in facts["clients"]), "the facts tell of each client")
        finally:
            for client in clients:
                client.close()


def sessions():
    """Handshakes that the server refuses, asks for, or has forgotten."""
    with Vpnd.wg(clients=2) as server, TcpSite("127.77.3.5") as site:
        server.refuse()
        with Client(server.conf(1)) as client:
            time.sleep(0.6)
            check(not client.seen()["up"] and server.facts()["refused"] >= 1, "a new client is refused")
            server.refuse(False)
            client.command("handshake")
            client.wait_up()
            check(client.who(site.ip, site.port) == "127.77.200.1", "and let in afterwards")

            check(server.renegotiate() == 1, "the server asks for new keys")
            facts = server.wait(lambda facts: any(event["what"] == "handshake" for event in facts["events"]), what="a handshake")
            time.sleep(0.2)
            seen = client.seen()
            check(seen["asked"] == 1 and seen["handshakes"] == 2, "and the client gives them", seen)
            check(client.who(site.ip, site.port) == "127.77.200.1", "and the tunnel works on")

            before = server.facts()["clients"][0]["index"]
            server.forget()
            check(client.ping("10.42.0.1", 700) is None, "after a restart the old keys are worth nothing")
            check(server.facts()["bad_packets"] >= 1, "and count as bad packets")
            client.command("handshake")
            time.sleep(0.2)
            check(client.ping("10.42.0.1") is not None and server.facts()["clients"][0]["index"] != before, "new keys, new session")

            server.first_only()
            client.command("handshake")
            time.sleep(0.3)
            check(client.seen()["handshakes"] == 4 and client.ping("10.42.0.1", 500) is None, "only the first packet is answered", client.seen())
            server.first_only(False)
            check(client.ping("10.42.0.1") is not None, "until all are again")


def ends():
    """The program goes when its input is closed, and not before."""
    server = Vpnd.wg()
    check(server.alive, "it runs")
    port = server.port
    server.close()
    check(not server.alive and server.process.returncode == 0, "and ends when told")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", port))
    check(True, "and its port is free again")
    for options, what in (({"listen": "0.0.0.0:0"}, "an address that is not on loopback"), ({"exit": "10.0.0.1"}, "an exit address that is not on loopback"), ({"names": {"x": "not an address"}}, "a name without an address")):
        try:
            Vpnd.wg(**options).close()
            check(False, f"{what} is refused")
        except VpndError as error:
            check("ended with 2" in str(error), f"{what} is refused", error)


if __name__ == "__main__":
    together(basics, several, sessions, ends)
    finish("WireGuard")
