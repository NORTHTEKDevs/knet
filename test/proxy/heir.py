# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A socket that outlives the program that made it, for t_session.py.

    python heir.py maker <proxy port> <host:port> <file>   makes a socket, starts the heir with it, ends
    python heir.py heir <proxy port> <host:port> <file> <handle>

The heir waits until the maker is gone, connects to the proxy with the socket it was given, asks for
the site by CONNECT and writes the first line of the answer into the file.
"""
import socket, subprocess, sys, time

if sys.argv[1] == 'maker':
    s = socket.socket()
    s.set_inheritable(True)
    subprocess.Popen([sys.executable, __file__, 'heir', *sys.argv[2:5], str(s.fileno())], close_fds=False,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000)
    sys.exit(0)
time.sleep(2.5)
port, target, told, handle = int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0, fileno=handle)
s.settimeout(10)
try:
    s.connect(('127.0.0.1', port))
    s.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
    got = s.recv(200).decode(errors='replace').split('\r\n')[0]
except OSError as e:
    got = 'no answer: %s' % e
with open(told, 'w') as f:
    f.write(got)
