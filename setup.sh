#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Makes everything package.sh needs, inside this repository: .tools/ and kryos/.
# Run it in Git Bash, once, and again after a change in runtime/:
#
#   sh setup.sh
#
# It needs the internet the first time and no administrator. It writes only inside the
# repository, except that rustup puts its Rust toolchain into its own folder.
# KNET_TOOLS=<folder>   another place for the tools than .tools
# KNET_SETUP_ONLY=check | fetch   stop after that step
set -eu

stop() { echo "setup: $*" >&2; exit 1; }

case $(uname -s) in
    MINGW* | MSYS*) ;;
    *)  if grep -qi microsoft /proc/version 2>/dev/null; then
            stop "this is Linux inside Windows (WSL). Open \"Git Bash\" from the Start menu and run  sh setup.sh  there."
        fi
        stop "knet is built on Windows, in Git Bash (https://git-scm.com/download/win)." ;;
esac

cd "$(dirname "$0")"
root=$(pwd -W)
tools=${KNET_TOOLS:-$root/.tools}
tools=$(cygpath -m "$tools")

# ---- 1. what has to be on the PC: everything missing is named at once ----------------
missing=""
need() { missing="$missing
  - $*"; }

command -v git > /dev/null 2>&1 || need "Git is missing: https://git-scm.com/download/win"
python -c 'import sys; sys.exit(sys.version_info < (3, 9))' > /dev/null 2>&1 ||
    need "Python 3.9 or newer is missing as the command \"python\" (the Microsoft Store placeholder does not count): https://www.python.org/downloads/ (tick \"Add python.exe to PATH\")"
if ! command -v rustup > /dev/null 2>&1; then
    need "Rust is missing (command \"rustup\"): https://rustup.rs/ (then open a new Git Bash)"
elif ! (cd / && rustup show 2> /dev/null) | grep -q '^Default host: *x86_64-pc-windows-msvc'; then
    need "Rust is not the 64-bit MSVC kind. Run  rustup set default-host x86_64-pc-windows-msvc  (https://rust-lang.github.io/rustup/installation/windows.html)"
fi
vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
vs=""
[ -f "$vswhere" ] && vs=$("$vswhere" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath -nologo | tr -d '\r')
[ -n "$vs" ] || need "Visual Studio Build Tools with \"Desktop development with C++\" are missing: https://visualstudio.microsoft.com/visual-cpp-build-tools/"
sdk=""
for lib in "/c/Program Files (x86)/Windows Kits/10/Lib"/*; do
    [ -f "$lib/um/x64/kernel32.lib" ] && [ -f "$lib/ucrt/x64/ucrt.lib" ] && sdk=$lib
done
[ -n "$sdk" ] || need "The Windows SDK is missing: in the Visual Studio Installer, \"Desktop development with C++\" with a Windows 10 or 11 SDK (https://developer.microsoft.com/windows/downloads/windows-sdk/)"
if [ ! -f kryos/bin/kryos.exe ]; then
    free=$(df -Pk . | awk 'NR == 2 { print int($4 / 1048576) }')
    [ "${free:-99}" -ge 6 ] || need "Too little free disk space: ${free} GB here, the build needs about 6 GB (https://support.microsoft.com/windows/free-up-drive-space-in-windows-85529ccb-c365-490d-b548-831022bc9b32)"
fi
# the C sources of some crates lie deep below .tools, and Microsoft's compiler stops at 260 letters
[ ${#tools} -le 90 ] || need "The folder is too deep: \"$tools\" has ${#tools} letters, at most 90 work. Clone nearer the root of the drive, for example C:/src/knet (https://learn.microsoft.com/windows/win32/fileio/maximum-file-path-limitation)"

[ -z "$missing" ] || stop "these are needed before anything is downloaded:$missing"
[ "${KNET_SETUP_ONLY:-}" = check ] && { echo "setup: everything needed is there."; exit 0; }

# ---- 2. downloads, each with a fixed SHA-256, and the Kryos sources ------------------
echo "setup: tools and sources (in $tools)"
KNET_TOOLS=$tools python -I pack/fetch.py
[ "${KNET_SETUP_ONLY:-}" = fetch ] && { echo "setup: fetched; nothing was built."; exit 0; }

# ---- 3. Rust, as rust-toolchain.toml says -------------------------------------------
rust=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml | tr -d '\r')
target=x86_64-unknown-linux-musl
if ! rustup target list --installed --toolchain "$rust" 2> /dev/null | grep -qx "$target"; then
    echo "setup: installing Rust $rust (rustup keeps it in its own folder)"
    rustup toolchain install "$rust" --profile minimal --target "$target"
fi

src=$tools/kryos-src
export RUSTUP_TOOLCHAIN="$rust"
export CARGO_HOME="$tools/cargo-home"
mkdir -p "$tools/tmp"
TMP=$(cygpath -w "$tools/tmp"); TEMP=$TMP; export TMP TEMP
export ZIG_GLOBAL_CACHE_DIR="$tools/zig-cache" ZIG_LOCAL_CACHE_DIR="$tools/zig-cache"

# Keep this PC's paths out of what is built. For Rust, the later of two prefixes wins. The C
# sources are another matter: a crate's build script may hand the compiler the short (8.3)
# names of a folder, so both kinds of name are taken off.
w() { cygpath -w "$1"; }
q() { printf "'%s'" "$(printf %s "$1" | sed "s/'/'\\\\''/g")"; }      # one word in CFLAGS
us=$(printf '\037')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$(w "$root")=knet$us--remap-path-prefix=$(w "$tools")=tools$us--remap-path-prefix=$(w "$CARGO_HOME")=cargo$us--remap-path-prefix=$(w "$src")=kryos"
mkdir -p "$CARGO_HOME"
msvc="" musl="-g0"
for dir in "$CARGO_HOME" "$tools"; do
    for name in "$(cygpath -w "$dir")" "$(cygpath -d "$dir")"; do
        msvc="$msvc $(q "-d1trimfile:$name\\")"
        musl="$musl $(q "-ffile-prefix-map=$name\\=") $(q "-ffile-prefix-map=$(printf %s "$name" | tr '\\' /)/=")"
    done
done
export CC_SHELL_ESCAPED_FLAGS=1
export CFLAGS_x86_64_pc_windows_msvc="$msvc"
export CFLAGS_x86_64_unknown_linux_musl="$musl"
export MSYS2_ENV_CONV_EXCL="CARGO_ENCODED_RUSTFLAGS;CFLAGS_x86_64_pc_windows_msvc;CFLAGS_x86_64_unknown_linux_musl"

# ---- 4. the compiler and the Windows libraries --------------------------------------
echo "setup: building the Kryos compiler and the Windows runtime (the longest step)"
(cd "$src/compiler" && CARGO_TARGET_DIR="$tools/target-cross" cargo build --release --locked \
    -p kryos-cli -p kryos-stdlib-native -p kryos-rt)
mkdir -p kryos/bin kryos/lib
# only what changed is copied, so that file times say when something is new
put() { cmp -s "$1" "$2" || cp "$1" "$2"; }
put "$tools/target-cross/release/kryos.exe" kryos/bin/kryos.exe
put "$tools/target-cross/release/kryos_rt.lib" kryos/lib/kryos_rt.lib
put "$tools/target-cross/release/kryos_stdlib_native.lib" kryos/lib/kryos_stdlib_native.lib
if ! diff -rq "$src/compiler/stdlib" kryos/stdlib > /dev/null 2>&1; then
    rm -rf kryos/stdlib
    cp -r "$src/compiler/stdlib" kryos/stdlib
fi

# ---- 5. zig under the names that build tools look for --------------------------------
shim=$tools/zig/bin
if [ ! -f "$shim/zigcc.exe" ] || [ ! -f "$shim/zigar.exe" ] || [ ! -f "$shim/clang.exe" ] || [ linux/zigshim.rs -nt "$shim/clang.exe" ]; then
    mkdir -p "$shim"
    rustc --edition 2021 -O -C strip=symbols --remap-path-prefix="$(w "$root")=knet" -o "$shim/zigcc.exe" linux/zigshim.rs
    cp "$shim/zigcc.exe" "$shim/zigar.exe"
    cp "$shim/zigcc.exe" "$shim/clang.exe"
fi

# ---- 6. the runtime of the Linux server ----------------------------------------------
echo "setup: building the Linux runtime"
(
    cd "$src/compiler"
    ZIG="$tools/zig/ziglang/zig.exe" CC_x86_64_unknown_linux_musl="$shim/zigcc.exe" AR_x86_64_unknown_linux_musl="$shim/zigar.exe" \
        CARGO_TARGET_DIR="$tools/target-linux" cargo build --release --locked -p kryos-stdlib-native \
        --no-default-features --features crypto,tls --target "$target"
)
put "$tools/target-linux/$target/release/libkryos_stdlib_native.a" kryos/lib/libkryos_stdlib_native.a

echo "setup: done. Next:  sh package.sh"
