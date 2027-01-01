#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Inside the test machine only. Builds a small internet around it:
#
#   cli  (NET:c::2) --- isp (router) --- this machine = the server (NET:f::2)
#   web  (NET:e::2) ---/
#
#   netns.sh routed   the provider routes NET:f::/64 to the server
#   netns.sh onlink   NET:f::/64 sits on the wire: the router asks for each address
#   netns.sh down
#
# NET is 2001:db8 unless set. The knet server refuses that documentation range, so tests
# against it use NET=2620:fe99; nothing here leaves the test machine.
# The website answers with the address it saw, on port 80.
set -eu
mode=${1:-routed}
N=${NET:-2001:db8}

down() {
    for n in isp web cli; do
        ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del $n 2>/dev/null || true
    done
    ip link del wan0 2>/dev/null || true
}
down
[ "$mode" = down ] && exit 0

for n in isp web cli; do ip netns add $n; ip -n $n link set lo up; done
ip netns exec isp sysctl -q -w net.ipv6.conf.all.forwarding=1

ip link add wan0 type veth peer name r-srv netns isp
ip link add w0 netns web type veth peer name r-web netns isp
ip link add c0 netns cli type veth peer name r-cli netns isp

# a fixed link-local for the router, so the server's gateway has a known name
ip -n isp link set r-srv address 02:00:00:00:00:01
ip link set wan0 up
for d in r-srv r-web r-cli; do ip -n isp link set $d up; done
ip -n web link set w0 up
ip -n cli link set c0 up

ip -n isp addr add fe80::1/64 dev r-srv nodad
ip -n isp addr add $N:e::1/64 dev r-web nodad
ip -n isp addr add $N:c::1/64 dev r-cli nodad
ip -n web addr add $N:e::2/64 dev w0 nodad
ip -n cli addr add $N:c::2/64 dev c0 nodad
ip -n web route add default via $N:e::1
ip -n cli route add default via $N:c::1

ip addr add $N:f::2/64 dev wan0 nodad
if [ "$mode" = onlink ]; then
    ip -n isp addr add $N:f::1/64 dev r-srv nodad
    ip -6 route add default via $N:f::1 dev wan0 metric 10
else
    ll=$(ip -6 -o addr show dev wan0 scope link | awk '{print $4}' | cut -d/ -f1)
    while [ -z "$ll" ]; do sleep 0.2; ll=$(ip -6 -o addr show dev wan0 scope link | awk '{print $4}' | cut -d/ -f1); done
    ip -n isp -6 route add $N:f::/64 via "$ll" dev r-srv
    ip -6 route add default via fe80::1 dev wan0 metric 10
fi

cat > /run/website.py <<'PY'
import http.server, socket
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"you are " + self.client_address[0].encode() + b"\n")
    def log_message(self, *a):
        pass
class S(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    request_queue_size = 256
S(("::", 80), H).serve_forever()
PY
ip netns exec web setsid python3 -I /run/website.py </dev/null >/dev/null 2>&1 &
sleep 1
echo "test network up ($mode)"
