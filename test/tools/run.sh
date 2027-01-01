#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Tests of web.kry and tools.kry.
#   sh run.sh          local test sites and the job table (stand-ins for proxy, pool, link)
#   sh run.sh tunnel   leaks, addresses, dns and speed through a local practice tunnel
#                      (real proxy and pool; uses the internet; prints this network's addresses)
#   sh run.sh update   asks GitHub for knet's newest release (uses the internet)
# Takes about a minute. Builds in build/, never next to the sources.
cd "$(dirname "$0")" || exit 1
K="$(cygpath -m "${KRYOS:-$PWD/../../kryos/bin/kryos.exe}")"
rm -rf build && mkdir -p build/src build/dir
cp ../../kryos.toml build/
cp ../../src/*.kry build/src/
if [ "$1" = tunnel ]; then
    cp tunnel.kry build/src/main.kry
    cd build && "$K" build . -o tun.exe || exit 1
    dir=$(cygpath -m "$PWD/dir")
    code=$(./tun.exe setup "$dir" 23600 | tail -1)
    ./tun.exe server "$dir" 23600 > server.log 2>&1 &
    server=$!
    sleep 1.5
    timeout 90 ./tun.exe run "$code" site
    kill $server
    exit 0
fi
cp main.kry build/src/main.kry
cp stubs/*.kry build/src/
(cd build && "$K" build . -o t.exe) || exit 1
if [ "$1" = update ]; then
    got=$(build/t.exe update)
    echo "$got"
    if echo "$got" | grep -Eq '^tag v[0-9]+\.[0-9]+\.[0-9]+$' &&
        echo "$got" | grep -Eq '^to 0\.0\.1: knet [0-9.]+ is there\. This is 0\.0\.1\. Get it at github\.com/NORTHTEKDevs/knet/releases\.$' &&
        echo "$got" | grep -q "^to itself: ''\$"; then
        echo "ok   GitHub names knet's newest release, and knet reads it"
        exit 0
    fi
    echo "FAIL what GitHub says about knet's newest release"
    exit 1
fi
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout build/key.pem -out build/cert.pem -days 1 -subj /CN=127.77.0.10 -addext subjectAltName=IP:127.77.0.10 2>/dev/null
cp sites.py build/
cd build || exit 1
python sites.py 50 > sites.log 2>&1 &
sites=$!
sleep 1.5
bad=0
want() {  # port limit room expected-start
    got=$(./t.exe parse "$1" 1 "$2" "$3" | head -1)
    case "$got" in "$4"*) echo "ok   $5: $got" ;; *) echo "FAIL $5: $got"; bad=1 ;; esac
}
whole="status 200 bytes 100000 sum 478848"
want 23000 5000 1000000 "$whole" good
want 23001 5000 1000000 "$whole" chunked
want 23002 5000 1000000 "$whole" "no length"
i=23003
for n in "huge length" "huge chunk" endless "cut short" "not http" "long header" "bad chunk size" "negative length"; do
    want $i 5000 1000000 "status -4 " "$n"
    i=$((i + 1))
done
want 23011 5000 1000000 "status 200 bytes 2 " "100 continue"
want 23012 3000 1000000 "status -2 " slow
want 23013 2000 1000000 "status -2 " silent
want 23000 3000 1000 "status -4 " "too large for the room"
got=$(./t.exe tls)
case "$got" in *"status -3 "*) echo "ok   wrong certificate refused" ;; *) echo "FAIL $got"; bad=1 ;; esac
# more than 500 connections: one such test at a time, and only when ports are free
lock="$(cygpath -u "${TEMP:-/tmp}")/knet-test/soak.lock"
mkdir -p "${lock%/*}"
if mkdir "$lock" 2>/dev/null; then
    if [ "$(netstat -an | grep -c TIME_WAIT)" -lt 2000 ]; then
        got=$(./t.exe parse 23014 2500 1000 100000 | tail -1) || bad=1
        case "$got" in "answers 2500:"*) echo "ok   random $got" ;; *) echo "FAIL random: $got"; bad=1 ;; esac
    else
        echo "skip random answers: too many connections in TIME_WAIT (SEED=0 and SEED=2500 make 5,000)"
    fi
    rmdir "$lock"
else
    echo "skip random answers: another long test holds the lock"
fi
kill $sites 2>/dev/null
timeout 180 ./t.exe jobs || bad=1
exit $bad
