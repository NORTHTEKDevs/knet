#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Copy a file in: put.sh <file> [folder or name inside, default /root/]
here=$(cygpath -m "$(dirname "$0")")
from=$(cygpath -m "$1")
# Git Bash would otherwise rewrite the path inside the test machine into a Windows one.
MSYS_NO_PATHCONV=1 exec python -I "$here/vm.py" put "$from" "${2:-/root/}"
