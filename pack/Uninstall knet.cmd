@echo off
@rem SPDX-License-Identifier: GPL-3.0-or-later
@rem Copyright (C) 2026 Northtek
set "KNET_HERE=%~dp0"
rem one line: this file is gone when the second half runs
cd /d "%TEMP%" && "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%KNET_HERE%setup.ps1" uninstall %* && exit 0 || exit 1
