# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Throwaway certificates for the tests, made anew in every run."""
import datetime, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DAY = datetime.timedelta(days=1)


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def name(text):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "knet test"), x509.NameAttribute(NameOID.COMMON_NAME, text)])


def new_key(kind):
    return rsa.generate_private_key(65537, 2048) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())


def pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


class Authority:
    def __init__(self, text, kind="ec"):
        self.key, self.name = new_key(kind), name(text)
        b = (x509.CertificateBuilder().subject_name(self.name).issuer_name(self.name).public_key(self.key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now() - DAY).not_valid_after(now() + 30 * DAY)
             .add_extension(x509.BasicConstraints(True, None), True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), False))
        self.cert = b.sign(self.key, hashes.SHA256())
        self.pem = self.cert.public_bytes(serialization.Encoding.PEM).decode()

    def leaf(self, text, server, kind="ec", start=-1, days=20):
        """certificate and key as PEM"""
        key = new_key(kind)
        use = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        b = (x509.CertificateBuilder().subject_name(name(text)).issuer_name(self.name).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now() + start * DAY).not_valid_after(now() + days * DAY)
             .add_extension(x509.BasicConstraints(False, None), False)
             .add_extension(x509.KeyUsage(True, False, kind == "rsa", False, False, False, False, False, False), True)
             .add_extension(x509.ExtendedKeyUsage([use]), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False))
        return b.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode(), pem_key(key)

    def leaf_v1(self, text):
        """an X.509 version 1 certificate with an RSA key, as VPN Gate hands out"""
        key = rsa.generate_private_key(65537, 2048)

        def der(tag, body):
            n = len(body)
            size = bytes([n]) if n < 128 else bytes([128 + (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
            return bytes([tag]) + size + body

        rsa_ca = isinstance(self.key, rsa.RSAPrivateKey)
        how = der(48, bytes.fromhex("06092a864886f70d01010b0500" if rsa_ca else "06082a8648ce3d040302"))
        time_ = lambda t: der(23, t.strftime("%y%m%d%H%M%SZ").encode())
        body = der(48, der(2, b"\x01" + os.urandom(8)) + how + self.name.public_bytes() + der(48, time_(now() - DAY) + time_(now() + 20 * DAY))
                   + name(text).public_bytes()
                   + key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        sign = self.key.sign(body, padding.PKCS1v15(), hashes.SHA256()) if rsa_ca else self.key.sign(body, ec.ECDSA(hashes.SHA256()))
        cert = x509.load_der_x509_certificate(der(48, body + how + der(3, b"\0" + sign)))
        assert cert.version == x509.Version.v1
        return cert.public_bytes(serialization.Encoding.PEM).decode(), pem_key(key)


def alone(text):
    """a server's certificate that vouches for itself: it is its own CA"""
    key = new_key("ec")
    b = (x509.CertificateBuilder().subject_name(name(text)).issuer_name(name(text)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now() - DAY).not_valid_after(now() + 20 * DAY)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True))
    return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode(), pem_key(key)
