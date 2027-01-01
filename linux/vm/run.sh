#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Run a command inside it: run.sh <command>
here=$(cygpath -m "$(dirname "$0")")
MSYS_NO_PATHCONV=1 exec python -I "$here/vm.py" run "$@"
