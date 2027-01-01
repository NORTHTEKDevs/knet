# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# For the test machine only: nothing of Windows' own housekeeping in the middle of a test.
# A machine that comes back from memory finds that hours have passed, and would start all of it.
if ($env:COMPUTERNAME -ne 'TESTBOX') { 'This is only for the test machine.'; exit 1 }
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance'
New-Item $k -Force -ErrorAction SilentlyContinue | Out-Null
Set-ItemProperty $k MaintenanceDisabled 1 -Type DWord
# updates: Windows switches its update service on again by itself, so the policy says no as well
$w = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
New-Item "$w\AU" -Force | Out-Null
Set-ItemProperty $w DisableWindowsUpdateAccess 1 -Type DWord
Set-ItemProperty $w DoNotConnectToWindowsUpdateInternetLocations 1 -Type DWord
Set-ItemProperty "$w\AU" NoAutoUpdate 1 -Type DWord
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' AutoDownload 2 -Type DWord
$no = 'WaaSMedicSvc', 'UsoSvc', 'wuauserv', 'DoSvc', 'InstallService', 'AppXSvc', 'TrustedInstaller', 'DiagTrack', 'WSearch', 'SysMain', 'edgeupdate', 'edgeupdatem'
foreach ($n in $no) {
    $r = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    if (Test-Path $r) { try { Set-ItemProperty $r Start 4 -Type DWord -ErrorAction Stop } catch {} }
    Stop-Service $n -Force -NoWait -ErrorAction SilentlyContinue
}
$keep = 'agent-system', 'agent-owner'
$s = New-Object -ComObject Schedule.Service
$s.Connect()
function Calm($folder) {
    foreach ($t in $folder.GetTasks(1)) {
        if ($keep -contains $t.Name) { continue }
        foreach ($i in $t.GetInstances(0)) { try { $i.Stop() } catch {} }
        try { $t.Enabled = $false; 'off' } catch { $t.Path }
    }
    foreach ($f in $folder.GetFolders(0)) { Calm $f }
}
$did = @(Calm ($s.GetFolder('\')))
Get-Process ngen, mscorsvw, TiWorker, CompatTelRunner -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$stays = @($did | Where-Object { $_ -ne 'off' })
"$($did.Count - $stays.Count) tasks of Windows are switched off, $($stays.Count) stay: $($stays -join ', ')"
"still running: $((Get-Service $no -ErrorAction SilentlyContinue | Where-Object Status -ne 'Stopped' | ForEach-Object Name) -join ', ')"
