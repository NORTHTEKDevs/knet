# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The four answers as Riseup and VPN Gate give them, made here: the shape of real ones
(samples/), addresses and keys of our own."""
import base64
import copy
import datetime
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

SAMPLES = pathlib.Path(__file__).resolve().parent / 'samples'
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
DAY = datetime.timedelta(days=1)
HEAD = '*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n'
RSA = rsa.generate_private_key(65537, 2048)
RSA2 = rsa.generate_private_key(65537, 2048)
EC = ec.generate_private_key(ec.SECP256R1())


def certificate(end, name='UNLIMITED', key=RSA, start=None):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = start or min(NOW - DAY, end - DAY)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


def key_text(key=RSA, new=False):
    form = serialization.PrivateFormat.PKCS8 if new else serialization.PrivateFormat.TraditionalOpenSSL
    return key.private_bytes(serialization.Encoding.PEM, form, serialization.NoEncryption()).decode()


def cert_answer(days=35.0, key=RSA, name='UNLIMITED'):
    """What /3/cert gives: the key first, then the certificate."""
    return key_text(key) + certificate(NOW + DAY * days, name, key)


REAL_JSON = (SAMPLES / 'eip-service.json').read_text(encoding='utf-8')
CA_FILE = (SAMPLES / 'ca.crt').read_text(encoding='ascii')
# the volunteers' relays have one authority and one key for all
V_CA = certificate(NOW + DAY * 3000, 'pretend authority', EC) + certificate(NOW + DAY * 3000, 'another authority', RSA2)
V_CERT = certificate(NOW + DAY * 3000, 'pretend client', RSA2)
V_KEY = key_text(RSA2)


def gateway(address, city='Paris', **more):
    g = copy.deepcopy(json.loads(REAL_JSON)['gateways'][0])
    g.update(ip_address=address, location=city, **more)
    return g


def eip(gateways, **more):
    d = json.loads(REAL_JSON)
    d['gateways'] = gateways
    d.update(more)
    return json.dumps(d, ensure_ascii=False)


def near(address, city='Paris', port=27194, protocols=('udp',)):
    """A gateway that a test plays on this PC."""
    return gateway(address, city, capabilities={'transport': [{'ports': [str(port)], 'protocols': list(protocols), 'type': 'openvpn'}]})


def conf(address, port=443, proto='tcp', ca=V_CA, cert=V_CERT, key=V_KEY, more='', crlf=True):
    t = (SAMPLES / 'relay.ovpn').read_text(encoding='ascii')
    for name, value in (('proto', proto), ('address', address), ('port', port), ('ca', ca), ('cert', cert), ('key', key)):
        t = t.replace(f'(({name}))', str(value))
    t += more
    return (t.replace('\n', '\r\n') if crlf else t).encode('utf-8', 'surrogateescape')


def row(address, country='JP', long='Japan', file=None, university=False, speed=50000000, sessions=5, host='vpn1', operator=None, **c):
    """One line of the list, as bytes. file: what is in the last cell instead of the relay's own file."""
    if operator is None:
        operator = b'Somebody_ Japan. Academic Use Only.' if university else b"somebody's owner"
    if file is None:
        file = base64.b64encode(conf(c.pop('remote', address), **c))
    cells = [host, address, 1000000, 12, speed, long, country, sessions, 5760213318, 14615412, 1090846061937687, '2weeks', operator, b'', file]
    return b','.join(x if isinstance(x, bytes) else str(x).encode('utf-8', 'surrogateescape') for x in cells) + b'\r\n'


def csv(rows, head=HEAD):
    return head.encode() + b''.join(rows) + b'*\r\n'


def real_rows():
    """The whole real list again, with other names, addresses and keys."""
    out = []
    lines = [x.split(',') for x in (SAMPLES / 'relays.txt').read_text(encoding='ascii').splitlines() if not x.startswith('#')]
    for i, (code, long, kind, proto, port, score, ping, speed, sessions, uptime, users, traffic) in enumerate(lines):
        ours = kind == 'university'
        address = f'219.100.37.{i + 1}' if ours else f'24.0.{i}.1'
        # some of the names in the real list are Japanese, and one is broken off in the middle of a letter
        operator = b'Somebody_ Japan. Academic Use Only.' if ours else [b"DESKTOP-1's owner", '\u3064\u304f\u3070 owner'.encode(), b'\xe3\x81\xa4\xe3\x81', b'say "hello"'][i % 4]
        out.append(row(address, code, long, university=ours, speed=speed, sessions=sessions, operator=operator, proto=proto, port=port))
    return out
