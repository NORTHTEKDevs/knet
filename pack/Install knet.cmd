@echo off
@rem SPDX-License-Identifier: GPL-3.0-or-later
@rem Copyright (C) 2026 Northtek
if not exist "%~dp0setup.ps1" goto missing
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" install %* from-cmd
if "%errorlevel%"=="100" exit /b 0
if "%errorlevel%"=="101" exit /b 1
echo.
echo The knet installer did not run to its end in Windows PowerShell. A rule on this PC may block scripts.
pause
exit /b 1
:missing
echo Unpack the whole knet folder first, then run "Install knet" from there.
pause
exit /b 1
