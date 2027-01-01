# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Runs once inside the test machine, at its first sign-in. Makes it quiet (no updates in the
# middle of a test) and lets the host in: by ssh, and by two serial ports that still work
# when knet has closed the network. Never run this on a real computer.
$ErrorActionPreference = 'Continue'
if ($env:COMPUTERNAME -ne 'TESTBOX') { 'This is only for the test machine.'; exit 1 }

foreach ($s in 'wuauserv', 'UsoSvc', 'DiagTrack', 'WSearch', 'SysMain', 'MapsBroker', 'DoSvc', 'edgeupdate', 'edgeupdatem', 'Spooler') {
    Set-Service $s -StartupType Disabled -ErrorAction SilentlyContinue
    Stop-Service $s -Force -ErrorAction SilentlyContinue
}
Get-ScheduledTask -TaskName ServerManager -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
powercfg /change monitor-timeout-ac 0
powercfg /change standby-timeout-ac 0
powercfg /hibernate off
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue

# ssh, only with our key. The host reaches it through QEMU's port on 127.0.0.1.
$auth = 'C:\ProgramData\ssh\administrators_authorized_keys'
New-Item -ItemType Directory -Force C:\ProgramData\ssh | Out-Null
Copy-Item C:\kit\key.pub $auth -Force
icacls $auth /inheritance:r /grant 'SYSTEM:F' /grant 'BUILTIN\Administrators:F' | Out-Null
Set-Service sshd -StartupType Automatic
Start-Service sshd
New-ItemProperty 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
New-NetFirewallRule -Name ssh-host -DisplayName 'ssh from the host' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -Profile Any | Out-Null

# Two listeners: COM1 with the system's rights, COM2 as the user without administrator rights.
$o = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\kit\agent.ps1 COM1'
$p = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName agent-system -Action $a -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $p -Settings $o -Force | Out-Null
$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\kit\agent.ps1 COM2'
$p = New-ScheduledTaskPrincipal -UserId owner -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName agent-owner -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn -User owner) -Principal $p -Settings $o -Force | Out-Null
Start-ScheduledTask agent-system
Start-ScheduledTask agent-owner
& C:\kit\calm.ps1
'first sign-in done'
