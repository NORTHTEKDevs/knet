# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# For package.sh, before the program is linked: Microsoft's C++ runtime goes into the program.
# The compiler asks for it as a DLL, VCRUNTIME140.dll, and a fresh Windows does not have that one.
# It names the libraries msvcrt.lib and vcruntime.lib; here it finds the ones without a DLL under
# these names. The rest of the runtime (ucrt) stays a DLL: that is a part of Windows.
#
#   . pack/crt.sh <empty folder for the two files>
crt=$1
where="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
vs=$("$where" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath -nologo | tr -d '\r')
vc=$(ls -d "$(cygpath -u "$vs")"/VC/Tools/MSVC/*/lib/x64 | sort -V | tail -1)
sdk=$(ls -d "/c/Program Files (x86)/Windows Kits/10/Lib"/*/ucrt/x64 | sort -V | tail -1)
sdk=${sdk%/ucrt/x64}
[ -f "$vc/libvcruntime.lib" ] && [ -f "$sdk/um/x64/kernel32.lib" ] || { echo "Microsoft's build tools are missing." >&2; exit 1; }
mkdir -p "$crt"
cp "$vc/libcmt.lib" "$crt/msvcrt.lib"
cp "$vc/libvcruntime.lib" "$crt/vcruntime.lib"
LIB="$(cygpath -w "$crt");$(cygpath -w "$vc");$(cygpath -w "$sdk/ucrt/x64");$(cygpath -w "$sdk/um/x64")"
_LINK_="-NODEFAULTLIB:libucrt.lib"
export LIB _LINK_
