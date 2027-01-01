#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Start the Linux test machine.
exec python -I "$(dirname "$0")/vm.py" up "$@"
