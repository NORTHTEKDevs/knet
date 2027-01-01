#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Stop it and throw away its changes.
exec python -I "$(dirname "$0")/vm.py" down "$@"
