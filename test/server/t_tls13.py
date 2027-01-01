# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The server speaks TLS 1.3 only: a client that offers at most 1.2 gets no handshake."""
import os, ssl, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def main():
    with Server('tls13') as srv:
        old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        old.check_hostname = False
        old.verify_mode = ssl.CERT_NONE
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            with old.wrap_socket(tcp_to((srv.ip, srv.port))) as s:
                raise AssertionError('the server agreed on ' + s.version())
        except (ssl.SSLError, ConnectionError) as e:
            print('ok TLS 1.2 refused:', type(e).__name__)
        s = srv.signin()
        assert b'knet' not in s.getpeercert(True).lower(), 'the certificate names the product'
        s.close()
        print('ok TLS 1.3 signs in, the certificate does not name knet')
    print('PASS tls13')


main()
