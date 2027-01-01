# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
#
# Installs, updates and removes knet for one Windows user. No administrator
# rights, except to remove the protected part when knet made one.
#
#   setup.ps1 install [quiet]
#   setup.ps1 uninstall [quiet] [data]     data: settings, servers and keys too
#
# "Install knet.cmd" adds from-cmd: the script then ends with 100 (done) or 101
# (it said what went wrong), so the .cmd knows that PowerShell ran it.
#
# Tests: KNET_INSTALL_DIR puts every place below "<that folder>-test" and a
# registry branch under HKCU\Software\knet-test. Questions are printed and
# answered from KNET_INSTALL_ANSWER_*, and what needs rights is only printed.
# KNET_INSTALL_BUILD, _BITS and _ARCH pretend another Windows.
# Keep this file plain ASCII: PowerShell 5.1 reads it in the old code page.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$what = "$($args[0])"
$quiet = $args -contains 'quiet'
$dataWanted = $args -contains 'data'
$fromCmd = $args -contains 'from-cmd'
$turnedOff = $false
$test = [bool]$env:KNET_INSTALL_DIR

function Or-Else($a, $b) { if ($a) { $a } else { $b } }

if ($test) {
    $to = [IO.Path]::GetFullPath($env:KNET_INSTALL_DIR).TrimEnd('\')
    $base = "$to-test"
    $desktop = Or-Else $env:KNET_INSTALL_DESKTOP "$base\Desktop"
    $menu = Or-Else $env:KNET_INSTALL_STARTMENU "$base\StartMenu"
    $data = Or-Else $env:KNET_INSTALL_DATA (Or-Else $env:KNET_TEST "$base\data")
    $part = Or-Else $env:KNET_INSTALL_PARTDIR "$base\part"
    $name = "$env:KNET_TEST_KEY"
    if ($name -notmatch '^[A-Za-z0-9-]{1,40}$') { $name = 'install' }
    $reg = "Software\knet-test\$name"
    $runKey = "$reg\Run"
    $onceKey = "$reg\RunOnce"
    $appKey = "$reg\Uninstall\knet"
    $approvedKey = "$reg\StartupApproved"
    # knet.exe restore must stay in the test too
    $env:KNET_TEST = $data
    $env:KNET_TEST_KEY = $name
} else {
    $to = Join-Path $env:LOCALAPPDATA 'Programs\knet'
    $desktop = [Environment]::GetFolderPath('Desktop')
    $menu = [Environment]::GetFolderPath('Programs')
    $data = Join-Path $env:LOCALAPPDATA 'knet'
    $part = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'knet'
    $windows = 'Software\Microsoft\Windows\CurrentVersion'
    $runKey = "$windows\Run"
    $onceKey = "$windows\RunOnce"
    $appKey = "$windows\Uninstall\knet"
    $approvedKey = "$windows\Explorer\StartupApproved\Run"
}
# What the download holds and the program folder gets. Nothing else that lies
# beside this script is copied.
$ships = 'knet.exe', 'knet.ico', 'wintun.dll', 'wintun-LICENSE.txt', 'trackers.txt', 'licences.txt', 'LICENSE.txt',
    'LICENSE-EXCEPTION.txt', 'NOTICE.txt', 'SOURCE.txt', 'README.txt', 'setup.ps1', 'Uninstall knet.cmd', 'ui', 'server'
# What earlier installers put there and this one does not: an update takes it away.
$dropped = 'install.ps1', 'Install knet.cmd'
$system = [Environment]::SystemDirectory
$powershell = "$system\WindowsPowerShell\v1.0\powershell.exe"

# --- talking to a person -------------------------------------------------------

function Box($text, $buttons, $icon, $default) {
    Add-Type -AssemblyName System.Windows.Forms
    $owner = New-Object Windows.Forms.Form
    $owner.TopMost = $true
    $answer = [Windows.Forms.MessageBox]::Show($owner, $text, 'knet', $buttons, $icon, $default)
    $owner.Dispose()
    return $answer
}

function Tell($text, $icon = 'Information') {
    if ($test) { Write-Host "SAY: $text"; return }
    Write-Host $text
    if (-not $quiet) { Box $text 'OK' $icon 'Button1' | Out-Null }
}

# Quiet and tests take the given answer; a test may set KNET_INSTALL_ANSWER_<name>.
function Ask($text, [bool]$usual, $key) {
    if ($quiet) { return $usual }
    if ($test) {
        Write-Host "ASK: $text"
        $given = [Environment]::GetEnvironmentVariable("KNET_INSTALL_ANSWER_$key")
        if ($given) { return $given -eq 'yes' }
        return $usual
    }
    $default = if ($usual) { 'Button1' } else { 'Button2' }
    return (Box $text 'YesNo' 'Question' $default) -eq 'Yes'
}

# --- programs and files --------------------------------------------------------

# Runs a program without a window. Its exit code, or -1 when it took too long.
function Run($exe, $arguments, $seconds) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $info.Arguments = $arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $env:TEMP
    $p = [Diagnostics.Process]::Start($info)
    $null = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($seconds * 1000)) { return -1 }
    return $p.ExitCode
}

function Inside($path, $folder) {
    return "$path".StartsWith("$folder\", [StringComparison]::OrdinalIgnoreCase)
}

function Knets {
    return @(Get-Process knet -ErrorAction SilentlyContinue | Where-Object { -not $test -or (Inside $_.Path $to) })
}

# Asks every knet to quit, the way closing a window does. It then turns itself
# off and puts the connection back. Never ended by force.
function Quit-Knet([bool]$ask) {
    $running = Knets
    if ($running.Count -eq 0) { return }
    if ($ask -and -not (Ask "knet is running. It is turned off while it is replaced, so this PC uses its normal connection for a moment.`n`nGo on?" $true 'QUIT')) {
        throw 'Nothing was changed. knet is still running.'
    }
    Write-Host 'Asking knet to quit...'
    $asked = @{}
    $until = (Get-Date).AddSeconds(40)
    while ($true) {
        foreach ($p in Knets) {
            $code = Run "$system\taskkill.exe" "/PID $($p.Id)" 10
            if ($code -eq 0 -or (Inside $p.Path $to)) { $asked[$p.Id] = $p }
        }
        Start-Sleep -Milliseconds 700
        $left = @($asked.Values | Where-Object { -not $_.HasExited })
        if ($left.Count -eq 0) { $script:turnedOff = $true; return }
        if ((Get-Date) -gt $until) { break }
    }
    throw 'knet did not quit. Choose Quit knet in its window or at the clock, then run this again. Nothing was changed.'
}

# A program that runs from the folder, or a file somebody holds open. Windows
# lets a folder be renamed under a running program, so this is looked at first.
function First-Busy($folder) {
    foreach ($file in Get-ChildItem -LiteralPath $folder -Recurse -File -Force) {
        if ($file.IsReadOnly) { continue }
        try { [IO.File]::Open($file.FullName, 'Open', 'ReadWrite', 'None').Close() } catch { return $file.Name }
    }
    return ''
}

function Need-Free($folder) {
    if (-not (Test-Path -LiteralPath $folder)) { return }
    $until = (Get-Date).AddSeconds(8)
    while ($true) {
        $busy = First-Busy $folder
        if (-not $busy) { return }
        if ((Get-Date) -gt $until) { break }
        Start-Sleep -Milliseconds 500
    }
    throw "The file $busy in the knet folder is in use. Close knet (or restart the PC), then run this again. Nothing was changed."
}

function Remove-Folder($folder) {
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $folder); $i++) {
        try { [IO.Directory]::Delete($folder, $true) } catch { Start-Sleep -Milliseconds 500 }
    }
    return -not (Test-Path -LiteralPath $folder)
}

function Move-Folder($from, $into) {
    try { [IO.Directory]::Move($from, $into) } catch {
        throw 'The knet folder is in use, perhaps by a window or a program that is open inside it. Close it (or restart the PC), then run this again. Nothing was changed.'
    }
}

# Up to 0.4 knet showed itself in a browser, with a profile of its own in this folder. That window
# is closed and the folder goes: knet has a window itself now. If it cannot go, it does no harm.
function Drop-Browser {
    $folder = "$data\window"
    if (-not (Test-Path -LiteralPath $folder)) { return }
    $mark = "--user-data-dir=$folder"
    $until = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $until) {
        $open = @(Get-CimInstance Win32_Process | Where-Object {
            $line = "$($_.CommandLine)"
            $at = $line.IndexOf($mark, [StringComparison]::OrdinalIgnoreCase)
            $at -ge 0 -and "$line ".Substring($at + $mark.Length, 1) -match '[ "]'
        })
        if ($open.Count -eq 0) { break }
        # only its first process has a window that can be asked; the others end with it
        foreach ($p in $open) { $null = Run "$system\taskkill.exe" "/PID $($p.ProcessId)" 10 }
        Start-Sleep -Milliseconds 700
    }
    $null = Remove-Folder $folder
}

# A folder that is there but is not knet's is never touched.
function Need-Ours {
    if ((Test-Path -LiteralPath $to) -and -not (Test-Path -LiteralPath "$to\knet.exe") -and -not (Test-Path -LiteralPath "$to\setup.ps1") -and @(Get-ChildItem -LiteralPath $to -Force).Count -gt 0) {
        throw "The folder $to holds something else than knet, so it is left alone."
    }
}

# --- registry and shortcuts ----------------------------------------------------

function Read-Value($key, $value) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($key)
    if (-not $k) { return '' }
    $v = "$($k.GetValue($value))"
    $k.Close()
    return $v
}

function Remove-Value($key, $value) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($key, $true)
    if ($k) { $k.DeleteValue($value, $false); $k.Close() }
}

function Write-Entry($version, $publisher) {
    $command = "`"$powershell`" -NoProfile -ExecutionPolicy Bypass -File `"$to\setup.ps1`" uninstall"
    $size = [int](((Get-ChildItem -LiteralPath $to -Recurse -File | Measure-Object Length -Sum).Sum + 1023) / 1024)
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($appKey)
    $k.SetValue('DisplayName', 'knet')
    $k.SetValue('DisplayVersion', $version)
    $k.SetValue('DisplayIcon', "$to\knet.ico")
    $k.SetValue('Publisher', $publisher)
    $k.SetValue('InstallLocation', $to)
    $k.SetValue('InstallDate', (Get-Date -Format yyyyMMdd))
    $k.SetValue('UninstallString', $command)
    $k.SetValue('QuietUninstallString', "$command quiet")
    $k.SetValue('EstimatedSize', $size, 'DWord')
    $k.SetValue('NoModify', 1, 'DWord')
    $k.SetValue('NoRepair', 1, 'DWord')
    $k.Close()
}

# The shortcut as the Shell sees it. WScript.Shell writes the empty file but
# cannot put a name outside the old code page into it.
function Open-Link($place) {
    return (New-Object -ComObject Shell.Application).NameSpace($place).ParseName('knet.lnk').GetLink
}

function Write-Shortcuts {
    foreach ($place in $desktop, $menu) {
        try {
            [IO.Directory]::CreateDirectory($place) | Out-Null
            $made = Join-Path $env:TEMP "knet-$PID.lnk"
            $empty = (New-Object -ComObject WScript.Shell).CreateShortcut($made)
            $empty.TargetPath = $powershell
            $empty.Save()
            Move-Item -LiteralPath $made -Destination "$place\knet.lnk" -Force
            $link = Open-Link $place
            $link.Path = "$to\knet.exe"
            # not the program folder: a program started from there would hold it
            $link.WorkingDirectory = $env:USERPROFILE
            $link.SetIconLocation("$to\knet.ico", 0)
            $link.Description = 'knet'
            $link.Save()
        } catch {
            Tell "A shortcut could not be made in $place. knet itself is installed in $to." 'Warning'
        }
    }
}

# Only shortcuts that lead into the folder we remove.
function Remove-Shortcuts {
    foreach ($place in $desktop, $menu) {
        $path = "$place\knet.lnk"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        if (Inside (Open-Link $place).Path $to) { Remove-Item -LiteralPath $path -Force }
    }
}

# --- install -------------------------------------------------------------------

# 64-bit Windows on an Intel or AMD processor, Windows 10 version 2004 or newer:
# below that, Windows lacks what knet calls.
function Need-Windows {
    $build = [Environment]::OSVersion.Version.Build
    $is64 = [Environment]::Is64BitOperatingSystem
    # from the registry: a program run in emulation is told another processor
    $processor = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
    if ($test) {
        if ($env:KNET_INSTALL_BUILD) { $build = [int]$env:KNET_INSTALL_BUILD }
        if ($env:KNET_INSTALL_BITS) { $is64 = $env:KNET_INSTALL_BITS -ne '32' }
        if ($env:KNET_INSTALL_ARCH) { $processor = $env:KNET_INSTALL_ARCH }
    }
    if (-not $is64) { throw 'knet was not installed, because it needs 64-bit Windows and this PC has 32-bit Windows.' }
    if ($processor -eq 'ARM64') { throw 'knet was not installed, because it does not run on Windows on ARM.' }
    if ($build -lt 19041) { throw 'knet was not installed, because it needs Windows 10 version 2004 (build 19041) or newer, or Windows 11.' }
}

function Install {
    Need-Windows
    $from = $PSScriptRoot
    foreach ($needed in 'knet.exe', 'knet.ico', 'wintun.dll', 'trackers.txt', 'ui\app.css', 'ui\fonts\inter.woff2', 'setup.ps1', 'Uninstall knet.cmd') {
        if (-not (Test-Path -LiteralPath "$from\$needed")) { throw "This folder is not complete ($needed is missing). Unpack the whole knet folder again and run it from there." }
    }
    if ($from -eq $to) { throw 'This is the installed knet already. Run "Install knet.cmd" from the folder you got knet in.' }
    Need-Ours
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo("$from\knet.exe")
    $version = $info.ProductVersion
    $old = ''
    if (Test-Path -LiteralPath "$to\knet.exe") { $old = [Diagnostics.FileVersionInfo]::GetVersionInfo("$to\knet.exe").ProductVersion }

    # everything into a new folder beside the old one, then the two change places
    $new = "$to.new"
    $gone = "$to.old"
    Write-Host "Copying knet $version..."
    if (-not (Remove-Folder $new)) { throw "The folder $new is in use. Restart the PC, then run this again. Nothing was changed." }
    try {
        [IO.Directory]::CreateDirectory($new) | Out-Null
        foreach ($item in $ships) {
            if (Test-Path -LiteralPath "$from\$item") { Copy-Item -LiteralPath "$from\$item" -Destination $new -Recurse -Force }
        }
        # Windows marks downloaded files and the copies keep the mark. Running
        # the installer was the answer to its question, so the installed files
        # are not marked, as with other installers. The download stays as it is.
        Get-ChildItem -LiteralPath $new -Recurse -File -Force | Unblock-File -ErrorAction SilentlyContinue
    } catch {
        $null = Remove-Folder $new
        throw "knet could not be copied: $($_.Exception.Message) Nothing was changed."
    }
    try {
        Quit-Knet $true
        Need-Free $to
        if (-not (Remove-Folder $gone)) { throw "The folder $gone is in use. Restart the PC, then run this again. Nothing was changed." }
        if (Test-Path -LiteralPath $to) { Move-Folder $to $gone }
        try { Move-Folder $new $to } catch {
            if (Test-Path -LiteralPath $gone) { [IO.Directory]::Move($gone, $to) }
            throw
        }
    } finally {
        $null = Remove-Folder $new
    }
    # what is not knet's goes back into the program folder, unchanged
    $stayed = $false
    if (Test-Path -LiteralPath $gone) {
        foreach ($other in Get-ChildItem -LiteralPath $gone -Force) {
            if (($ships + $dropped) -contains $other.Name) { continue }
            try { $other.MoveTo("$to\$($other.Name)") } catch { $stayed = $true }
        }
    }
    Write-Entry $version $info.CompanyName
    Write-Shortcuts
    if ($stayed) { Tell "Some files of yours could not be moved back. They are in $gone. Move them out before you install knet again." 'Warning' }
    else { $null = Remove-Folder $gone }
    Drop-Browser

    $done = if (-not $old) { "knet $version is installed." } elseif ($old -eq $version) { "knet $version was installed again. Your settings are as before." } else { "knet was updated from $old to $version. Your settings are as before." }
    if ($quiet) { Write-Host $done; return }
    if (Ask "$done`nYou find it on the Desktop and in the Start menu.`n`nStart it now?" $true 'START') {
        if ($test -and $env:KNET_INSTALL_ANSWER_START -ne 'yes') { return }
        $start = New-Object Diagnostics.ProcessStartInfo
        $start.FileName = "$to\knet.exe"
        $start.WorkingDirectory = $env:USERPROFILE
        $null = [Diagnostics.Process]::Start($start)
    }
}

# --- uninstall -----------------------------------------------------------------

# The protected part in Program Files, the firewall rules and knet's service when
# there is one, with one Windows question. What runs with rights is readable text
# in the command itself: not a file that any program could change, and not
# encoded. Nothing from the user goes into it, and it holds no double quote, so
# it needs no escaping.
function Remove-Part {
    $folder = Test-Path -LiteralPath $part
    $rule = if ($test) { [bool]$env:KNET_INSTALL_RULE } else { (Run "$system\netsh.exe" 'advfirewall firewall show rule name=knet' 30) -eq 0 }
    $service = if ($test) { [bool]$env:KNET_INSTALL_SERVICE } else { Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\knet' }
    if (-not $folder -and -not $rule -and -not $service) { return }
    $refused = "Windows did not approve removing knet's protected part, so nothing was removed. Run the uninstall again and choose Yes."
    $script = @'
$env:PSModulePath = $PSHOME + '\Modules';
$ErrorActionPreference = 'Stop';
try {
$folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'knet';
$system = [Environment]::SystemDirectory;
$until = (Get-Date).AddSeconds(15);
while (Get-Process knet -ErrorAction SilentlyContinue | Where-Object { ('' + $_.Path).StartsWith($folder + '\', 'OrdinalIgnoreCase') }) {
if ((Get-Date) -gt $until) { exit 3 };
Start-Sleep -Milliseconds 500
};
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\knet';
$ours = [string][char]34 + $folder + '\knet.exe' + [char]34 + ' ';
if ((Test-Path -LiteralPath $key) -and ('' + (Get-ItemProperty -LiteralPath $key).ImagePath).StartsWith($ours, 'OrdinalIgnoreCase')) {
$sc = $system + '\sc.exe';
& $sc stop knet | Out-Null;
& $sc delete knet | Out-Null;
if ($LASTEXITCODE -ne 0) { exit 1 }
};
if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force };
& ($system + '\netsh.exe') advfirewall firewall delete rule name=knet | Out-Null;
exit 0
} catch { exit 1 }
'@
    # one line; only a service that runs knet's protected copy is deleted
    $arguments = '-NoProfile -Command "' + ($script -replace '\r?\n', ' ') + '"'
    if ($test) {
        $also = if ($service) { ', and the service knet' } else { '' }
        Write-Host "WOULD ASK WINDOWS: remove the folder $part and the firewall rules named knet$also"
        Write-Host "WOULD RUN: $arguments"
        if ($env:KNET_INSTALL_ANSWER_WINDOWS -eq 'no') { throw $refused }
        return
    }
    try {
        $p = Start-Process $powershell $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
    } catch { throw $refused }
    if ($p.ExitCode -eq 3) { throw 'The protected part of knet is still running and blocking. Open knet and choose Restore my connection, or restart the PC, then uninstall again. Nothing was removed.' }
    if ($p.ExitCode -ne 0) { throw "knet's protected part in $part could not be removed. Restart the PC and uninstall again." }
}

# The adapter named knet: something of knet still holds the connection.
function Holding {
    if ($test) { return Test-Path -LiteralPath "$data\leftover" }
    return [bool](Get-NetAdapter -Name knet -ErrorAction SilentlyContinue)
}

function Uninstall {
    $here = Test-Path -LiteralPath $to
    if ($here -and $PSScriptRoot -ne $to) { throw 'This is not the installed knet. Remove it in Windows Settings, Apps, Installed apps.' }
    Need-Ours
    $anything = $here -or (Test-Path -LiteralPath "$to.old") -or (Test-Path -LiteralPath $part) -or (Read-Value $appKey 'DisplayName')
    if (-not $anything) {
        Remove-Shortcuts
        Tell 'knet is not installed. There was nothing to remove.'
        return
    }
    if (-not (Ask 'Remove knet from this PC?' $true 'REMOVE')) { return }
    $wipe = $dataWanted -or (Ask "Also delete your settings, servers and keys?`n`nNo keeps them for the next time you install knet." $false 'DATA')

    Quit-Knet $false
    $hadData = Test-Path -LiteralPath $data
    if (Test-Path -LiteralPath "$to\knet.exe") {
        Write-Host 'Putting your normal connection back...'
        if ((Run "$to\knet.exe" 'restore' 30) -ne 0) {
            throw 'knet could not put the Windows proxy back. Open Windows Settings, Network and internet, Proxy, switch the manual proxy off, then uninstall again. Nothing was removed.'
        }
    }
    $until = (Get-Date).AddSeconds(10)
    while (Holding) {
        if ((Get-Date) -gt $until) { throw 'knet is still blocking this PC. Open knet and choose Restore my connection, or restart the PC, then uninstall again. Nothing was removed.' }
        Start-Sleep -Milliseconds 500
    }
    Need-Free $to
    Remove-Part

    # renaming first: when it cannot be done, the rest stays as it was
    $gone = "$to.old"
    if (Test-Path -LiteralPath $to) {
        $null = Remove-Folder $gone
        Move-Folder $to $gone
    }
    if (Inside (Read-Value $runKey 'knet').TrimStart('"') $to) {
        Remove-Value $runKey 'knet'
        Remove-Value $approvedKey 'knet'
    }
    if (Inside (Read-Value $onceKey 'knet-restore').TrimStart('"') $to) { Remove-Value $onceKey 'knet-restore' }
    Remove-Shortcuts
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($appKey, $false)
    $left = @($gone, "$to.new" | Where-Object { -not (Remove-Folder $_) })

    $said = 'knet was removed.'
    Drop-Browser
    if ($wipe) {
        if (Remove-Folder $data) { $said += ' Your settings, servers and keys are deleted.' }
        else { $said += "`nSome settings could not be deleted because a program is still using them. Restart the PC and delete the folder $data." }
    } else {
        # "restore" makes the folder; a knet that was never started leaves none
        if (-not $hadData -and (Test-Path -LiteralPath $data) -and @(Get-ChildItem -LiteralPath $data -Force).Count -eq 0) { $null = Remove-Folder $data }
        if (Test-Path -LiteralPath $data) { $said += "`nYour settings, servers and keys are still in $data." }
    }
    if ($left.Count) { $said += "`nDelete this folder yourself after a restart: $($left -join ', ')" }
    Tell $said
}

# --- start ---------------------------------------------------------------------

try {
    # a program's own folder cannot be removed
    Set-Location -LiteralPath $env:TEMP
    [Environment]::CurrentDirectory = $env:TEMP
    $lock = New-Object Threading.Mutex($false, ('knet-setup-' + ($to.ToLower() -replace '[^a-z0-9]', '-')))
    try { $free = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $free = $true }
    if (-not $free) { throw 'Another knet installer is already open.' }
    if ($what -eq 'install') { Install }
    elseif ($what -eq 'uninstall') { Uninstall }
    else { throw 'Use "Install knet.cmd" or "Uninstall knet.cmd".' }
    exit $(if ($fromCmd) { 100 } else { 0 })
} catch {
    $text = $_.Exception.Message
    if ($turnedOff) { $text += ' knet was turned off for this; open it to use it again.' }
    Tell $text 'Error'
    exit $(if ($fromCmd) { 101 } else { 1 })
}
