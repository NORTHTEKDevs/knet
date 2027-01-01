#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Installing over an older version, and removing: under real systemd, inside the test machine, as
# root. Keys and the pairing code stay, a port another program holds is refused and nothing changes,
# a misspelled option of uninstall.sh stops it, --keep-keys keeps the keys, a plain removal does not.
# Wants in /root/old the version installed before (install.sh, uninstall.sh, knet),
# in /root/pkg the new one, and the test network already up.
cd /root/t
bad=0
check() { if eval "$2" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; bad=$((bad+1)); fi; }
say() { echo "--- $*"; }
code() { sed -n 's/^\(knet1\..*\)/\1/p' "$1"; }
hold() { setsid python3 -I -c "import socket,time; s=socket.socket(socket.AF_INET6); s.bind(('::',$1)); s.listen(); time.sleep(600)" </dev/null >/dev/null 2>&1 & held=$!; sleep 1; }
free() { kill $held; sleep 1; }
state() { echo "services: $(systemctl is-active knet), server.conf: $(grep '^port' /etc/knet/server.conf 2>/dev/null), listening: $(ss -ltnH | awk '{print $4}' | grep -c ':443$') on 443"; }

say "the old version, installed"
(cd /root/old && sh install.sh) > old.log 2>&1 || { cat old.log; exit 1; }
state
say "OLD install.sh --port 8443 while another program holds 8443"
hold 8443
(cd /root/old && sh install.sh --port 8443) > old2.log 2>&1; echo "exit $?"; grep -v '^knet1\.' old2.log | tail -3
sleep 3; state
free
(cd /root/old && sh install.sh --port 443) > old3.log 2>&1 || { cat old3.log; exit 1; }
state

say "NEW installed over the old"
keys=$(cat /etc/knet/token /etc/knet/cert.pem /etc/knet/key.pem | sha256sum)
(cd /root/pkg && sh install.sh) > new.log 2>&1; check "update succeeds" "[ $? = 0 ]"
check "keys stay" "[ \"\$(cat /etc/knet/token /etc/knet/cert.pem /etc/knet/key.pem | sha256sum)\" = \"$keys\" ]"
check "code stays" "[ \"$(code new.log)\" = \"$(code old.log)\" ]"
check "new program runs" "cmp /usr/local/bin/knet /root/pkg/knet && systemctl is-active knet"
(cd /root/pkg && sh install.sh) > again.log 2>&1; check "update while knet holds its own port succeeds" "[ $? = 0 ]"
say "NEW --port 8443 while another program holds it"
hold 8443
cp /etc/knet/server.conf conf.before
(cd /root/pkg && sh install.sh --port 8443) > new2.log 2>&1; rc=$?
tail -1 new2.log
check "refused" "[ $rc != 0 ] && grep -q 'already used' new2.log"
sleep 3; state
check "the server goes on as before" "systemctl is-active knet && cmp /etc/knet/server.conf conf.before && ss -ltnH 'sport = :443' | grep -q ."
free
(cd /root/pkg && sh install.sh --port 8443) > new3.log 2>&1; check "a free port is taken" "[ $? = 0 ] && ss -ltnH 'sport = :8443' | grep -q ."
(cd /root/pkg && sh install.sh --port 443) > new4.log 2>&1; check "and back" "[ $? = 0 ] && ss -ltnH 'sport = :443' | grep -q ."
say "stopped knet, its port taken by another"
systemctl stop knet; hold 443
(cd /root/pkg && sh install.sh) > new5.log 2>&1; check "refused too" "[ $? != 0 ] && grep -q 'already used' new5.log"
free; systemctl start knet

say "uninstall with a misspelled option (new)"
for o in --keep-key -keep-keys keep "--keep-keys extra"; do
    (cd /root/pkg && sh uninstall.sh $o) > un.log 2>&1; rc=$?
    check "'$o' stops: $(cat un.log)" "[ $rc != 0 ] && [ -f /etc/knet/token ] && [ -x /usr/local/bin/knet ] && systemctl is-active knet"
done
(cd /root/pkg && sh uninstall.sh --keep-keys); check "--keep-keys keeps them" "[ -f /etc/knet/token ] && [ ! -e /usr/local/bin/knet ]"
(cd /root/pkg && sh install.sh) > new6.log 2>&1; check "installed again, same code" "[ \"$(code new6.log)\" = \"$(code old.log)\" ]"
(cd /root/pkg && sh uninstall.sh); check "uninstall removes keys and user" "[ ! -e /etc/knet ] && ! id knet"

say "OLD uninstall.sh with a misspelled option"
(cd /root/old && sh install.sh) > old4.log 2>&1
(cd /root/old && sh uninstall.sh --keep-key); echo "exit $?"; ls /etc/knet 2>&1
echo "$bad failed"
