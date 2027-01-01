# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Inside the test machine, in the client namespace: speak the tunnel protocol to the real
# server with its pairing code, ask for the website from N different generated addresses,
# and compare with what the website saw.
#
#   python3 -I ask.py <server address> <pairing code> <count>
import base64, concurrent.futures, hashlib, ipaddress, random, socket, ssl, struct, sys

server, code, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
raw = base64.urlsafe_b64decode(code[6:] + "=" * (-len(code[6:]) % 4))
pin, token = raw[1:33], raw[33:65]
port = struct.unpack(">H", raw[65:67])[0]
site = server.rsplit(":f::", 1)[0] + ":e::2"


def exactly(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise OSError("closed")
        b += d
    return b


def signed_in():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((server, port), timeout=20))
    assert hashlib.sha256(s.getpeercert(True)).digest() == pin, "wrong certificate"
    s.sendall(b"\x02" + token)
    return s, exactly(s, 35)


def request(s, exit_address):
    host = site.encode()
    s.sendall(b"\x01" + exit_address + b"\x00" + bytes([len(host)]) + host + struct.pack(">H", 80))
    return exactly(s, 17)[0]


def one(source):
    try:
        s, _ = signed_in()
        with s:
            status = request(s, source.packed)
            if status != 0:
                return "status %d" % status
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            got = b""
            while d := s.recv(4096):
                got += d
        seen = got.split(b"you are ")[1].strip().decode()
        return "ok" if ipaddress.ip_address(seen) == source else "seen " + seen
    except (OSError, IndexError, AssertionError) as e:
        return repr(e)


try:
    s, welcome = signed_in()
    s.close()
except OSError as e:
    sys.exit("could not sign in: %r" % e)
flags, bits = welcome[1], welcome[18]
if not flags & 2:
    sys.exit("the server says it cannot make addresses (flags %d)" % flags)
prefix = ipaddress.ip_network((welcome[2:18], bits))
addresses = set()
while len(addresses) < count:
    addresses.add(prefix[random.randrange(1, prefix.num_addresses)])
# the server lets one address have 8 connections waiting to sign in
with concurrent.futures.ThreadPoolExecutor(6) as pool:
    results = list(pool.map(one, addresses))
ok = results.count("ok")
print("%d of %d connections were seen by the website from the address asked for, %d different addresses" % (ok, count, len(addresses)))
if ok != count:
    print("first failure:", next(r for r in results if r != "ok"))
sys.exit(0 if ok == count else 1)
