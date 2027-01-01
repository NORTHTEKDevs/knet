#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds knet, fills dist/knet (the folder the program runs from) and makes the download,
# dist/knet-<version>-windows-x64.zip with its .sha256. Run "sh setup.sh" once first.
#
#   sh package.sh             build dist/knet and the zip
#   sh package.sh install     the same, then run the installer in dist/knet (pack/setup.ps1)
#
# KNET_BUILD=debug    the plain build of the program. Default is the optimised one.
# KNET_LINUX=         the Linux server program is built when it is missing or older than its
#                     sources. =1 always builds it, =0 never (then there must be one).
# KNET_INSTALL_DIR    for tests: install into this folder, with shortcuts and
#                     the rest beside it (see pack/setup.ps1)
# KNET_TOOLS, KRYOS   another tool folder than .tools, another compiler than kryos/bin/kryos.exe
# The version is written once in kryos.toml; the program has to say the same.
set -eu
cd "$(dirname "$0")"
knet=$(pwd -W)
tools=$(cygpath -m "${KNET_TOOLS:-$knet/.tools}")
kryos=$(cygpath -m "${KRYOS:-$knet/kryos/bin/kryos.exe}")
lib=$(dirname "$(dirname "$kryos")")/lib
version=$(sed -n 's/^version = "\(.*\)"/\1/p' kryos.toml | tr -d '\r')
out=$knet/dist/knet
work=$knet/dist/.work
server=linux/out/server/knet

fail() { echo "package: $*" >&2; exit 1; }

# What goes into dist/knet, beside the folders ui/ and server/: "name there|where it comes from".
# Files from the repository get Windows line ends, so only text belongs there.
files() {
    cat <<LIST
knet.exe|$work/knet.exe
knet.ico|$work/knet.ico
wintun.dll|$tools/wintun/x/wintun/bin/amd64/wintun.dll
wintun-LICENSE.txt|$tools/wintun/x/wintun/LICENSE.txt
trackers.txt|$tools/trackers/adguard-dns-filter.txt
README.txt|pack/README.txt
LICENSE.txt|LICENSE
LICENSE-EXCEPTION.txt|LICENSE-EXCEPTION.md
NOTICE.txt|NOTICE
licences.txt|pack/licences.txt
setup.ps1|pack/setup.ps1
Install knet.cmd|pack/Install knet.cmd
Uninstall knet.cmd|pack/Uninstall knet.cmd
LIST
}

[ "${1:-}" = "" ] || [ "${1:-}" = install ] || { echo "usage: sh package.sh [install]" >&2; exit 2; }
[ -n "$version" ] || fail "No version in kryos.toml."
if [ -f src/about.kry ]; then
    said=$(sed -n 's/^fn about_version() -> str { return "\([0-9.]*\)" }.*/\1/p' src/about.kry)
    [ -n "$said" ] || fail "src/about.kry has no line: fn about_version() -> str { return \"$version\" }"
else
    said=$(grep -o 'json_kstr(w, "version", "[0-9.]*")' src/api.kry | grep -o '[0-9][0-9.]*' || true)
fi
[ -z "$said" ] || [ "$said" = "$version" ] || fail "The program says version $said, kryos.toml says $version."
for f in "$kryos" "$lib/kryos_rt.lib" "$lib/kryos_stdlib_native.lib" "$tools/zig/bin/clang.exe"; do
    [ -f "$f" ] || fail "$f is missing. Run 'sh setup.sh' first."
done
# everything that is only copied is there before the long build starts
files | while IFS='|' read -r name from; do
    case $from in "$work"/*) continue ;; esac
    [ -s "$from" ] || fail "$from is missing (for $name)."
done
[ -d ui ] || fail "The folder ui is missing."

# the Linux server program
build_server=0
case ${KNET_LINUX:-} in
    1) build_server=1 ;;
    0) [ -f $server ] || fail "KNET_LINUX=0, and there is no $server. Leave KNET_LINUX unset to build it." ;;
    "") if [ ! -f $server ]; then
            build_server=1
        else
            modules=$(sed -n 's/^modules="\(.*\)"/\1/p' linux/server/build.sh)
            [ -n "$modules" ] || fail "linux/server/build.sh has no line modules=\"...\"."
            for f in $(for m in $modules; do echo "src/$m.kry"; done) linux/server/src/main.kry \
                     linux/server/kryos.toml linux/server/build.sh "$kryos" "$lib/libkryos_stdlib_native.a"; do
                if [ "$f" -nt $server ]; then build_server=1; fi
            done
        fi ;;
    *) fail "KNET_LINUX is 1, 0 or unset." ;;
esac
if [ $build_server = 1 ]; then
    echo "package: building the Linux server program"
    sh linux/server/build.sh
fi

echo "package: building knet $version"
rm -rf "$knet/dist/.work"
mkdir -p "$work" "$out"
cp -r src kryos.toml "$work/"
. pack/crt.sh "$work/crt"
if [ "${KNET_BUILD:-release}" = release ]; then
    KNET_TOOLS=$tools KRYOS=$kryos bash linux/llvm-windows.sh "$work" "$work/knet.exe"
else
    # from inside the folder: the plain build writes the names of the source files into the program
    (cd "$work" && KRYOS_RT_LIB=$lib/kryos_rt.lib KRYOS_STDLIB_NATIVE_LIB=$lib/kryos_stdlib_native.lib \
        "$kryos" build . -o knet.exe)
fi
python -I pack/windows.py "$work/knet.exe" "$work/knet.ico" "$version"
python -I pack/needs.py "$work/knet.exe"

# dist/knet holds exactly what is listed; knet.exe goes first, so that nothing is touched while it runs
mv -f "$work/knet.exe" "$out/knet.exe" || fail "Quit the knet that runs from dist/knet, then run this again."
find "$out" -mindepth 1 -maxdepth 1 ! -name knet.exe -exec rm -rf {} +
files | while IFS='|' read -r name from; do
    case $name in knet.exe) continue ;; esac
    case $from in
        "$work"/* | "$tools"/*) cp "$from" "$out/$name" ;;
        *) sed 's/\r$//; s/$/\r/' "$from" > "$out/$name" ;;
    esac
done
# where the source of exactly this program is, for whoever gets only the download
commit=$(sed -n "s/^KRYOS_COMMIT = '\(.*\)'/\1/p" pack/fetch.py)
[ -n "$commit" ] || fail "pack/fetch.py has no line KRYOS_COMMIT = '...'."
printf 'The source code of knet %s: https://github.com/NORTHTEKDevs/knet/tree/v%s\r\nIt is built with Kryos, commit %s of https://github.com/NORTHTEKDevs/kryos-lang,\r\nand the changes to it in the folder runtime/ of that source code.\r\n' \
    "$version" "$version" "$commit" > "$out/SOURCE.txt"
cp -r ui "$out/ui"
mkdir -p "$out/server"
cp $server "$out/server/knet"
for f in install.sh uninstall.sh; do tr -d '\r' < "linux/$f" > "$out/server/$f"; done
# the server program is a program too: its licences travel with it
for f in LICENSE.txt LICENSE-EXCEPTION.txt NOTICE.txt SOURCE.txt licences.txt; do tr -d '\r' < "$out/$f" > "$out/server/$f"; done
rm -rf "$knet/dist/.work"

# the checks
files | while IFS='|' read -r name from; do
    [ -s "$out/$name" ] || fail "$out/$name is missing."
done
for f in SOURCE.txt ui server/knet server/install.sh server/uninstall.sh server/LICENSE.txt server/licences.txt; do
    [ -e "$out/$f" ] || fail "$out/$f is missing."
done
python -I pack/names.py "$out"

zip=$knet/dist/knet-$version-windows-x64.zip
python -I pack/zip.py "$out" "$zip"
echo "package: built $out"
echo "package: built $zip"
cat "$zip.sha256"

if [ "${1:-}" = install ]; then
    powershell -NoProfile -ExecutionPolicy Bypass -File "$out/setup.ps1" install
fi
