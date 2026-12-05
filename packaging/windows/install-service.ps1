<#
.SYNOPSIS
Install the PClient Windows service.

.DESCRIPTION
Requires an elevated PowerShell session. Place pclientd.exe, pclient.exe and the
official wintun.dll from https://www.wintun.net/ in -BinaryDir before running.

The service runs as LocalSystem. Only the selected desktop SID may connect to its
control pipe. Persistent and boot-time WFP blocks remain installed if the service
stops, crashes or the machine restarts.
#>
[CmdletBinding()]
param(
    [string]$BinaryDir = (Join-Path $PSScriptRoot "..\..\target\release"),
    [string]$ClientSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value),
    [string]$InstallDir = (Join-Path $env:ProgramFiles "PClient"),
    [string]$StateDir = (Join-Path $env:ProgramData "PClient"),
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}
if ($ClientSid -notmatch '^S-1-5-21-[0-9-]+$') {
    throw "ClientSid must be a local user SID (S-1-5-21-...)."
}

$daemon = Join-Path $BinaryDir "pclientd.exe"
$client = Join-Path $BinaryDir "pclient.exe"
$wintun = Join-Path $BinaryDir "wintun.dll"
foreach ($file in @($daemon, $wintun)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing required file: $file"
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
Copy-Item -LiteralPath $daemon -Destination $InstallDir -Force
Copy-Item -LiteralPath $wintun -Destination $InstallDir -Force
if (Test-Path -LiteralPath $client) {
    Copy-Item -LiteralPath $client -Destination $InstallDir -Force
}

# The state directory contains the durable armed marker and service lock.
& icacls.exe $StateDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
# Program files are readable by users but writable only by administrators.
& icacls.exe $InstallDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

$installedDaemon = Join-Path $InstallDir "pclientd.exe"
$binaryPath = "`"$installedDaemon`" --service --state-dir `"$StateDir`" --client-sid `"$ClientSid`""

$existing = Get-Service -Name PClient -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name PClient -Force
    }
    & sc.exe delete PClient | Out-Null
    Start-Sleep -Seconds 1
}

New-Service -Name PClient `
    -BinaryPathName $binaryPath `
    -DisplayName "PClient traffic protection" `
    -Description "Routes TCP through a proxy chain and enforces a fail-closed WFP kill switch." `
    -StartupType Automatic | Out-Null
& sc.exe failure PClient reset= 0 actions= restart/5000/restart/5000/restart/5000 | Out-Null
& sc.exe description PClient "Routes TCP through a proxy chain and enforces a fail-closed WFP kill switch." | Out-Null

if (-not $NoStart) {
    Start-Service -Name PClient
    $service = Get-Service -Name PClient
    Write-Host "PClient service is $($service.Status). Authorized desktop SID: $ClientSid"
}
else {
    Write-Host "PClient service installed. Start it with: Start-Service PClient"
}
Write-Host "The Windows backend has not yet passed native leak testing; see docs/ARCHITECTURE.md."
