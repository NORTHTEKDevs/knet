#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds what the tests drive into out/: the whole program as it ships (LLVM), a driver for way.kry and
# inner.kry, and a practice server whose questions "over TLS" go in the clear, so that a test can answer
# them: nobody here has a certificate for 1.1.1.1.   build.sh [way|front|quick]   quick: without LLVM (also when zig is not there)
set -e
cd "$(dirname "$0")"
kryos=${KRYOS:-../../kryos/bin/kryos.exe}
tools=${KNET_TOOLS:-../../.tools}
what=${1:-all}

project() { # name, main file, modules...
    d=out/$1; main=$2; shift 2
    mkdir -p $d/src
    printf '[package]\nname = "%s"\nversion = "1.0.0"\n' "${d#out/}" > $d/kryos.toml
    for m in "$@"; do cp ../../src/$m.kry $d/src/; done
    cp $main $d/src/main.kry
}

if [ $what != front ]; then
    project way way_main.kry mem addr wire win netcfg way inner
    $kryos build out/way -o out/way.exe
fi
if [ $what != way ]; then
    project front front_main.kry mem addr wire dns inner nslook server
    sed -i -e '/^    fn kryos_tls_/d' -e 's/kryos_tls_wrap(c, .*)$/c/' -e '/kryos_tls_tune(h/d' -e 's/kryos_tls_send(/kryos_tcp_send(/' \
        -e 's/kryos_tls_recv_within(/kryos_tcp_recv_within(/' -e 's/kryos_tls_close(/tcp_close(/' out/front/src/nslook.kry
    $kryos build out/front -o out/front.exe
fi
case $what in
all)
    if [ -f "$(cygpath -u "$tools")/zig/ziglang/zig.exe" ]; then unset MSYS_NO_PATHCONV; bash ../../linux/llvm-windows.sh ../.. "$(pwd -W)/out/knet.exe"
    else echo "note: no zig in $tools, so the plain build is tested"; $kryos build ../.. -o out/knet.exe; fi ;;
quick) $kryos build ../.. -o out/knet.exe ;;
esac
