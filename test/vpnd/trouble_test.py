# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Every kind of trouble does what it says, in the direction it is asked for, and nothing
without it. Numbered datagrams go to a site and come back; one datagram in the tunnel is one
packet outside."""
import statistics
import struct
import threading
import time

from check import check, finish, near, together
from client import Client
from testsite import TcpSite, UdpSite, sha256
from vpnd import Vpnd


def flood(client, echo, count, gap=0.0, size=100, patience=0.7):
    """Sends numbered datagrams; returns which came to the site, which came back, and after
    how many milliseconds."""
    first = len(echo.arrived)
    sent, back, times = {}, [], []
    with client.udp(echo.ip, echo.port) as flow:
        done = threading.Event()

        def listen():
            while True:
                data = flow.receive(patience)
                if data is None:
                    if done.is_set():
                        return
                    continue
                number = struct.unpack(">I", data.split(b"|", 1)[1][:4])[0]
                back.append(number)
                times.append((time.perf_counter() - sent[number]) * 1000)

        listener = threading.Thread(target=listen)
        listener.start()
        for number in range(count):
            sent[number] = time.perf_counter()
            flow.send(struct.pack(">I", number) + bytes(size - 4))
            if gap:
                time.sleep(gap)
            elif number % 20 == 19:
                time.sleep(0.001)
        done.set()
        listener.join()
    there = [struct.unpack(">I", data[:4])[0] for data in echo.arrived[first:]]
    return there, back, times


def lost(numbers, count):
    return 1 - len(set(numbers)) / count


def runs(numbers, count):
    """The lengths of the gaps in a list of numbers."""
    there, found, length = set(numbers), [], 0
    for number in range(count):
        if number in there:
            if length:
                found.append(length)
            length = 0
        else:
            length += 1
    return found


def stage(ip):
    server = Vpnd.wg()
    client, echo = Client(server.conf()), UdpSite(ip)
    client.wait_up()
    return server, client, echo


def times():
    """A busy computer can only make packets later: the least time is what the link adds."""
    server, client, echo = stage("127.77.4.1")
    with server, client, echo:
        there, back, ms = flood(client, echo, 200, gap=0.002)
        check(there == back == list(range(200)) and min(ms) < 5, "no trouble: all there, in order, at once", len(there), len(back), min(ms))
        server.trouble("up", delay=60)
        _, _, ms = flood(client, echo, 50, gap=0.005)
        check(60 <= min(ms) < 68, "60 ms on the way up", min(ms), statistics.median(ms))
        server.trouble("down", delay=90)
        _, _, ms = flood(client, echo, 50, gap=0.005)
        check(150 <= min(ms) < 160, "and 90 ms on the way down", min(ms), statistics.median(ms))
        server.calm("up")
        _, _, ms = flood(client, echo, 50, gap=0.005)
        check(90 <= min(ms) < 98, "each for itself", min(ms), statistics.median(ms))
        server.trouble("down", delay=60, jitter=40)
        there, back, ms = flood(client, echo, 300, gap=0.01)
        check(back == list(range(300)), "jitter keeps the order")
        spread = statistics.quantiles(ms, n=10)
        check(20 <= min(ms) < 45 and spread[-1] - spread[0] > 15, "60 ms, 40 more or less: from 20 on, and spread", min(ms), spread[0], spread[-1], max(ms))
        server.trouble("down", rate=20, queue=200)
        before = server.facts()["down"]
        began = time.monotonic()
        there, back, ms = flood(client, echo, 1500, size=1000)
        spent = time.monotonic() - began - 0.7
        after = server.facts()["down"]
        room = 20e6 / 8 * (spent + 0.2)
        size = (after["bytes"] - before["bytes"]) / (after["packets"] - before["packets"])
        check(len(there) == 1500 and 0.05 < lost(back, 1500) and len(back) * size < room * 1.1, "a link of 20 Mbit/s brings no more than that", lost(back, 1500), len(back) * size, room)
        check(near(max(ms), 200, plus=60), "and its queue makes packets wait up to 200 ms", max(ms))
        check(after["queue_full"] == 1500 - len(back), "and it counts what it dropped")


def losses():
    server, client, echo = stage("127.77.4.2")
    with server, client, echo:
        server.trouble("up", loss=0.1)
        there, back, _ = flood(client, echo, 4000)
        check(near(lost(there, 4000), 0.1, plus=0.025) and there == back, "a tenth is lost on the way up, nothing down", lost(there, 4000), len(there) - len(back))
        check(server.facts()["up"]["lost"] == 4000 - len(there), "and counted", server.facts()["up"]["lost"], 4000 - len(there))
        server.trouble("down", loss=0.1)
        server.calm("up")
        there, back, _ = flood(client, echo, 4000)
        check(len(there) == 4000 and near(lost(back, 4000), 0.1, plus=0.025), "the same down", lost(back, 4000))
        check(statistics.mean(runs(back, 4000)) < 1.4, "one at a time", statistics.mean(runs(back, 4000)))
        server.trouble("down", burst=0.01, burst_len=10)
        there, back, _ = flood(client, echo, 4000)
        gaps = runs(back, 4000)
        check(near(statistics.mean(gaps), 10, plus=3), "bursts of ten", gaps)
        server.trouble("down", reorder=0.05, reorder_ms=8)
        there, back, _ = flood(client, echo, 2000, gap=0.0005)
        late = sum(1 for at, number in enumerate(back) if any(other > number for other in back[max(0, at - 40):at]))
        check(sorted(back) == list(range(2000)) and near(late / 2000, 0.05, plus=0.025), "one in twenty comes after later ones", late, len(back))


def copies():
    server, client, echo = stage("127.77.4.3")
    with server, client, echo:
        before = client.seen()
        check(before["twice"] == before["broken"] == 0, "nothing comes twice or broken by itself")
        server.trouble("down", dup=0.1)
        there, back, _ = flood(client, echo, 2000)
        twice = client.seen()["twice"]
        check(len(back) == 2000 and near(twice, 200, plus=50), "a tenth comes twice, and the client notices", twice)
        server.trouble("down", corrupt=0.1)
        there, back, _ = flood(client, echo, 2000)
        broken = client.seen()["broken"]
        check(near(lost(back, 2000), 0.1, plus=0.03) and near(broken, 200, plus=60), "a tenth is damaged, and the client throws it away", broken, len(back))
        server.trouble("up", corrupt=0.1)
        server.calm("down")
        bad = server.facts()["bad_packets"]
        there, back, _ = flood(client, echo, 2000)
        bad = server.facts()["bad_packets"] - bad
        check(len(there) < 2000 and bad == 2000 - len(there), "damaged on the way up, the server throws it away", bad, len(there))
        server.trouble(mtu=1000)
        with client.udp(echo.ip, echo.port) as flow:
            flow.send(bytes(800))
            small = flow.receive(1)
            flow.send(bytes(1100))
            check(small is not None and flow.receive(0.4) is None, "a packet above the MTU of the way does not arrive")
        check(server.facts()["up"]["too_big"] == 1, "and is counted")


def silence():
    server, client, echo = stage("127.77.4.4")
    with server, client, echo, TcpSite("127.77.4.4") as site:
        got = {}

        def fetch():
            got.update(client.get(site.ip, site.port, 30_000_000, limit=20))

        server.trouble(rate=100)
        fetching = threading.Thread(target=fetch)
        fetching.start()
        time.sleep(0.8)
        server.trouble(silent=True)
        time.sleep(0.05)
        before = client.seen()["outer_in"]
        check(client.ping("10.42.0.1", 700) is None and client.seen()["outer_in"] == before, "complete silence")
        server.calm()
        check(client.ping("10.42.0.1", 1000) is not None, "and it passes")
        fetching.join()
        check(got["sha256"] == sha256(30_000_000), "a download comes through it whole", got)


def speeds():
    """TCP through trouble: the limits of the way, not of the server."""
    server, client, echo = stage("127.77.4.5")
    with server, client, echo, TcpSite("127.77.4.5") as site:
        count = 40_000_000
        got = client.get(site.ip, site.port, count, window=8_000_000)
        free = count * 8 / got["seconds"] / 1e6
        check(got["sha256"] == sha256(count) and free > 150, f"{free:.0f} Mbit/s without trouble")
        server.trouble(rate=50, queue=50)
        got = client.get(site.ip, site.port, 10_000_000)
        speed = 80 / got["seconds"]
        check(got["sha256"] == sha256(10_000_000) and 35 < speed < 51, f"{speed:.0f} Mbit/s over a link of 50", got)
        server.trouble(delay=100)
        got = client.get(site.ip, site.port, 60_000_000, window=8_000_000)
        speed = 480 / got["seconds"]
        check(got["sha256"] == sha256(60_000_000) and speed > 60, f"{speed:.0f} Mbit/s over 200 ms")
        check(client.seen()["window"] >= 64 << 10, "the server's window")
        server.do("congestion", name="bbr")
        server.trouble(delay=100, loss=0.01)
        got = client.get(site.ip, site.port, 10_000_000, window=8_000_000, limit=25)
        speed = got["bytes"] * 8e-6 / got["seconds"]
        check(got["sha256"] == sha256(10_000_000) and speed > 5, f"{speed:.0f} Mbit/s over 200 ms with 1% loss, with BBR")
        check(server.facts()["stack"]["segments_sent_again"] > 50, "and lost segments were sent again")
        server.trouble(delay=20)
        sent = client.put(site.ip, site.port, 20_000_000, window=8_000_000)
        speed = 160 / sent["seconds"]
        check(sent["answer"] == sha256(20_000_000) and client.seen()["window"] > 2_000_000, f"{speed:.0f} Mbit/s up over 40 ms, and a window of {client.seen()['window'] >> 10} KB")


if __name__ == "__main__":
    together(times, losses, copies, silence)
    together(speeds)
    finish("Trouble")
