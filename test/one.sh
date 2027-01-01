#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# knet's tests. See test/one.py and test/README.md; --list shows the suites.
cd "$(dirname "$0")/.." || exit 1
exec python -u test/one.py "$@"
