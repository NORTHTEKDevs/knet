#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Installs or updates the knet server. Debian and Ubuntu, run as root.
#
#   sh install.sh [--host NAME_OR_ADDRESS] [--port N] [--prefix ADDRESS/LEN | --no-generate] [--bin FILE]
#
# Running it again replaces the program and keeps the keys and settings.
set -eu
umask 022

BIN=/usr/local/bin/knet
ETC=/etc/knet              # keys and settings, owned by the user knet
LIB=/usr/local/lib/knet    # what root runs, owned by root
UNITS=/etc/systemd/system

say() { printf '%s\n' "$*"; }
die() { printf 'knet install: %s\n' "$*" >&2; exit 1; }

host= port= prefix= generate=yes src="$(dirname "$0")/knet"
while [ $# -gt 0 ]; do
    case $1 in
        --host|--port|--prefix|--bin)
            [ $# -ge 2 ] || die "$1 needs a value."
            case $1 in --host) host=$2 ;; --port) port=$2 ;; --prefix) prefix=$2 ;; --bin) src=$2 ;; esac
            shift 2 ;;
        --no-generate) generate=no; shift ;;
        *) die "I do not know the option $1. Options: --host, --port, --prefix, --no-generate, --bin." ;;
    esac
done

[ "$(id -u)" = 0 ] || die "Run this as root (sudo sh install.sh)."
[ "$(uname -m)" = x86_64 ] || die "This build is for x86-64 servers. This one is $(uname -m)."
[ -d /run/systemd/system ] || die "This server does not use systemd, so knet cannot be installed this way."
command -v ip >/dev/null || die "The ip command is missing. Install iproute2 and run this again."
[ -f "$src" ] || die "The program file $src is not there. Copy knet next to install.sh, or use --bin."

# What an earlier install wrote wins over guessing, so an update changes nothing by itself.
conf() { [ -f "$ETC/server.conf" ] && sed -n "s/^$1 *= *//p" "$ETC/server.conf" | tail -n 1 || true; }
[ -n "$host" ] || host=$(conf host)
[ -n "$port" ] || port=$(conf port)
[ -n "$port" ] || port=443
if [ -z "$prefix" ] && grep -qx no-generate "$LIB/installed" 2>/dev/null; then generate=no; fi
if [ -z "$prefix" ] && [ $generate = yes ]; then prefix=$(conf prefix); fi
case $port in ''|*[!0-9]*) die "The port must be a number from 1 to 65535." ;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "The port must be a number from 1 to 65535."

# ---- the public addresses ---------------------------------------------------

public4() {
    a=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
    case $a in
        ''|10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*)
            # Behind the provider's translation: ask what the outside sees.
            a=$(curl -4 -s -m 8 -A knet-setup https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p') || a= ;;
    esac
    printf '%s' "$a"
}
ip4=$(public4)
[ -n "$host" ] || host=$ip4
[ -n "$host" ] || die "I could not find this server's public address. Run again with --host and the address or name."

# ---- the range for generated addresses ----------------------------------------

# pick ADDRESS/LEN MODE TAKEN...  MODE exact: the network of that range.
# MODE own: a part of the interface's network that holds none of the TAKEN addresses,
# so that the gateway and neighbours are never claimed.
pick() {
    awk -v want="$1" -v mode="$2" -v taken="$3" '
    function hexval(c) { return index("0123456789abcdef", c) - 1 }
    function bits(a,   n, p, h, t, i, j, na, nb, g, out, v) {
        a = tolower(a); sub(/%.*/, "", a)
        n = split(a, p, "::")
        if (n > 2) return ""
        na = split(p[1], h, ":"); nb = (n == 2) ? split(p[2], t, ":") : 0
        if (n == 1 && na != 8) return ""
        if (n == 2 && na + nb > 7) return ""
        for (i = na + 1; i <= 8 - nb; i++) h[i] = "0"
        for (i = 1; i <= nb; i++) h[8 - nb + i] = t[i]
        out = ""
        for (i = 1; i <= 8; i++) {
            g = h[i]
            if (g !~ /^[0-9a-f]+$/ || length(g) > 4) return ""
            g = substr("0000" g, length(g) + 1)
            for (j = 1; j <= 4; j++) {
                v = hexval(substr(g, j, 1))
                out = out int(v / 8) int(v / 4) % 2 int(v / 2) % 2 v % 2
            }
        }
        return out
    }
    function text(b,   i, j, v, out) {
        out = ""
        for (i = 0; i < 8; i++) {
            v = 0
            for (j = 1; j <= 16; j++) v = v * 2 + substr(b, i * 16 + j, 1)
            out = out (i ? ":" : "") sprintf("%x", v)
        }
        return out
    }
    function zeros(n,   s) { s = ""; while (length(s) < n) s = s "0"; return s }
    function free_of_taken(b, len,   n, t, i) {
        n = split(taken, t, " ")
        for (i = 1; i <= n; i++) if (substr(bits(t[i]), 1, len) == substr(b, 1, len)) return 0
        return 1
    }
    BEGIN {
        if (split(want, w, "/") != 2 || w[2] !~ /^[0-9]+$/) exit 1
        len = w[2] + 0; b = bits(w[1])
        if (b == "" || len < 32 || len > 120) exit 1
        if (mode == "exact") { print text(substr(b, 1, len) zeros(128 - len)) "/" len; exit 0 }
        if (len <= 64) {
            split("6b6e 6b6f 6b70 6b71", groups, " ")
            for (k = 1; k <= 4; k++) {
                c = substr(b, 1, 64) substr(bits("::" groups[k]), 113, 16) zeros(48)
                if (free_of_taken(c, 80)) { print text(c) "/80"; exit 0 }
            }
        } else if (len < 120) {
            c = substr(b, 1, len) "1" zeros(127 - len)
            if (free_of_taken(c, len + 1)) { print text(c) "/" (len + 1); exit 0 }
        }
        exit 1
    }'
}

iface=$(ip -6 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
if [ $generate = yes ]; then
    if [ -n "$prefix" ]; then
        prefix=$(pick "$prefix" exact "") || die "The IPv6 range must look like 2001:db8:1:2::/64, with a length from 32 to 120."
    elif [ -n "$iface" ]; then
        own=$(ip -6 -o addr show dev "$iface" scope global | grep -v -e deprecated -e temporary |
              awk '{print $4}' | grep -v '^f[cd]' || true)
        taken="$(printf '%s\n' $own | cut -d/ -f1 | tr '\n' ' ') $(ip -6 route show default | sed -n 's/.* via \([^ ]*\).*/\1/p' | tr '\n' ' ')"
        for a in $own; do
            prefix=$(pick "$a" own "$taken") && break || prefix=
        done
    fi
    [ -n "$prefix" ] || say "No IPv6 range to make addresses from was found, so generated addresses stay off. If your provider gave this server a range, run again with --prefix."
fi
[ -z "$prefix" ] || [ -n "$iface" ] || die "This server has no IPv6 route to the internet. Run again with --no-generate."

# ---- user and program ---------------------------------------------------------

id knet >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin knet
mkdir -p "$LIB"
install -d -o knet -g knet -m 0700 "$ETC"
install -m 0755 "$src" "$BIN.new"

# Only the port the running knet has may be in use: that one is its own.
if command -v ss >/dev/null &&
   { [ "$port" != "$(conf port)" ] || ! systemctl is-active --quiet knet 2>/dev/null; } &&
   ss -ltnH "sport = :$port" | grep -q .; then
    rm -f "$BIN.new"
    die "Port $port is already used by another program on this server. Choose another with --port."
fi
mv -f "$BIN.new" "$BIN"

# ---- keys and settings --------------------------------------------------------

set -- setup --dir "$ETC" --host "$host" --port "$port"
[ -z "$prefix" ] || set -- "$@" --prefix "$prefix"
out=$(cd / && umask 077 && runuser -u knet -- "$BIN" "$@" 2>&1) || die "knet setup failed: $out"
code=$(printf '%s\n' "$out" | grep -o 'knet1\.[A-Za-z0-9_-]*' | tail -n 1)
[ -n "$code" ] || die "knet setup did not print a pairing code. It said: $out"

[ -f "$ETC/server.conf" ] || die "knet setup did not write $ETC/server.conf."
# setup keeps the lines it did not write (limits and the like). Only the public IPv4
# address is ours to add: the server must know it, to refuse connections to itself.
case $ip4 in
    ''|*[!0-9.]*) ;;
    *) runuser -u knet -- sh -c "umask 077
        { grep -v '^ *public4 *=' $ETC/server.conf; echo 'public4 = $ip4'; } > $ETC/server.conf.new &&
        mv $ETC/server.conf.new $ETC/server.conf" ;;
esac

# ---- network: generated addresses and the firewall -----------------------------

# Take back what an earlier run set, so that a changed port or range leaves nothing over.
[ ! -x "$LIB/net.sh" ] || "$LIB/net.sh" down
had() { [ -f "$LIB/installed" ] && grep -qx "$1" "$LIB/installed"; }
note() { had "$1" || echo "$1" >> "$LIB/installed"; }
drop_note() { [ ! -f "$LIB/installed" ] || sed -i "\\#^$1\$#d" "$LIB/installed"; }

for old in $(sed -n 's/^ufw //p' "$LIB/installed" 2>/dev/null); do
    [ "$old" = "$port" ] || { ufw delete allow "$old/tcp" >/dev/null || true; drop_note "ufw $old"; }
done
for old in $(sed -n 's/^firewalld //p' "$LIB/installed" 2>/dev/null); do
    [ "$old" = "$port" ] || { firewall-cmd -q --permanent --remove-port="$old/tcp" && firewall-cmd -q --reload || true; drop_note "firewalld $old"; }
done

if [ $generate = no ]; then note no-generate; else drop_note no-generate; fi

filter=no
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ! ufw show added | grep -q "^ufw allow $port/tcp\b"; then
        ufw allow "$port/tcp" comment knet >/dev/null
        note "ufw $port"
    fi
    say "Firewall (ufw): port $port/tcp is open."
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd -q --query-port="$port/tcp"; then
        firewall-cmd -q --permanent --add-port="$port/tcp"
        firewall-cmd -q --add-port="$port/tcp"
        note "firewalld $port"
    fi
    say "Firewall (firewalld): port $port/tcp is open."
elif command -v iptables >/dev/null && iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT DROP|-j (REJECT|DROP)'; then
    filter=yes
    say "Firewall (iptables): port $port/tcp will be open while knet runs."
elif command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -q 'hook input .*policy drop'; then
    say "Note: your nftables rules block incoming connections. Allow TCP port $port in them yourself."
fi

cat > "$LIB/net.sh" <<NET
#!/bin/sh
# Written by the knet installer. "up" at start and after every reboot, "down" takes it back.
case \$1 in
up)
NET
if [ -n "$prefix" ]; then
    cat >> "$LIB/net.sh" <<NET
    # Every address in the range is this machine's own (AnyIP).
    ip -6 route replace local $prefix dev lo
    sysctl -q -w net.ipv6.ip_nonlocal_bind=1
NET
fi
if [ $filter = yes ]; then
    cat >> "$LIB/net.sh" <<NET
    for t in iptables ip6tables; do
        \$t -C INPUT -p tcp --dport $port -m comment --comment knet -j ACCEPT 2>/dev/null ||
        \$t -I INPUT -p tcp --dport $port -m comment --comment knet -j ACCEPT
    done
NET
fi
printf '    ;;\ndown)\n' >> "$LIB/net.sh"
[ -z "$prefix" ] || echo "    ip -6 route del local $prefix dev lo 2>/dev/null" >> "$LIB/net.sh"
if [ $filter = yes ]; then
    cat >> "$LIB/net.sh" <<NET
    for t in iptables ip6tables; do
        \$t -D INPUT -p tcp --dport $port -m comment --comment knet -j ACCEPT 2>/dev/null
    done
NET
fi
printf '    ;;\nesac\nexit 0\n' >> "$LIB/net.sh"
chmod 0755 "$LIB/net.sh"

# A router that has the range "on link" asks for each address by neighbour
# discovery; ndppd answers for all of them. On a routed range nobody asks, so
# it does no harm there and nothing has to be guessed.
ndp=no
if [ -n "$prefix" ]; then
    if ! command -v ndppd >/dev/null; then
        say "Installing ndppd, which answers the router for the generated addresses."
        { DEBIAN_FRONTEND=noninteractive apt-get install -y -q ndppd >/dev/null 2>&1 ||
          { apt-get update -q >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q ndppd >/dev/null 2>&1; }; } || true
        if command -v ndppd >/dev/null; then
            note ndppd
            systemctl disable --now --quiet ndppd.service 2>/dev/null || true
        fi
    fi
    if command -v ndppd >/dev/null; then
        ndp=yes
        cat > "$LIB/ndppd.conf" <<NDP
proxy $iface {
    router yes
    rule $prefix {
        static
    }
}
NDP
    else
        say "Note: ndppd could not be installed. Generated addresses work only if your provider routes $prefix to this server."
    fi
fi

# ---- services -------------------------------------------------------------------

cat > "$UNITS/knet-net.service" <<UNIT
[Unit]
Description=knet: addresses and firewall
Wants=network-online.target
After=network-online.target ufw.service firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB/net.sh up
ExecStop=$LIB/net.sh down

[Install]
WantedBy=multi-user.target
UNIT

if [ $ndp = yes ]; then
    cat > "$UNITS/knet-ndp.service" <<UNIT
[Unit]
Description=knet: answer neighbour discovery for generated addresses
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=$(command -v ndppd) -c $LIB/ndppd.conf
Restart=always
RestartSec=5
DynamicUser=yes
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=64M

[Install]
WantedBy=multi-user.target
UNIT
else
    systemctl disable --now --quiet knet-ndp.service 2>/dev/null || true
    rm -f "$UNITS/knet-ndp.service" "$LIB/ndppd.conf"
fi

cat > "$UNITS/knet.service" <<UNIT
[Unit]
Description=knet server
Wants=network-online.target knet-net.service
After=network-online.target knet-net.service
StartLimitIntervalSec=0

[Service]
User=knet
Group=knet
ExecStart=$BIN server --dir $ETC
Restart=always
RestartSec=3
LimitNOFILE=65536
TasksMax=8192
MemoryMax=75%

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT

units="knet-net.service knet.service"
[ $ndp = no ] || units="knet-net.service knet-ndp.service knet.service"
systemctl daemon-reload
systemctl enable --quiet $units
for u in $units; do systemctl restart "$u" || die "$u did not start. See: journalctl -u $u"; done
sleep 2
for u in $units; do
    systemctl is-active --quiet "$u" || die "$u stopped right after starting. See: journalctl -u $u"
done

say "knet is running on port $port."
if [ -n "$prefix" ]; then say "Generated addresses come from $prefix (interface $iface)."; fi
say "Paste this code into the knet dashboard. It is a secret."
say "----- knet pairing code -----"
say "$code"
say "----- end of pairing code -----"
