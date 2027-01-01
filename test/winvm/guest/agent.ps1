# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Runs inside the test machine. Reads one line at a time from a serial port, "<number> <base64
# of a script>", runs it, and answers "<number> <base64 of what it printed>". Unlike ssh it
# goes on working while knet keeps the network closed.
param([string]$Port)
$s = New-Object System.IO.Ports.SerialPort $Port, 115200, None, 8, One
$s.ReadBufferSize = 1048576
$s.NewLine = "`n"
$s.Encoding = [Text.Encoding]::ASCII
$s.DtrEnable = $true
$s.RtsEnable = $true
$s.Open()
$s.WriteLine('0 cmVhZHk=')
while ($true) {
    $line = $s.ReadLine().Trim()
    $cut = $line.IndexOf(' ')
    if ($cut -lt 1) { continue }
    $id = $line.Substring(0, $cut)
    try {
        $code = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line.Substring($cut + 1)))
        $out = (& ([scriptblock]::Create($code)) 2>&1 | Out-String -Width 400)
    } catch { $out = 'ERROR ' + $_ }
    if ($null -eq $out) { $out = '' }
    $s.WriteLine($id + ' ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($out)))
}
