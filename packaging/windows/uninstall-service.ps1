<#
.SYNOPSIS
Stop PClient, explicitly remove its persistent WFP block, and delete the service.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "PClient"),
    [string]$StateDir = (Join-Path $env:ProgramData "PClient")
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
}

$daemon = Join-Path $InstallDir "pclientd.exe"
$service = Get-Service -Name PClient -ErrorAction SilentlyContinue
if ($null -ne $service) {
    if ($service.Status -ne "Stopped") {
        Stop-Service -Name PClient -Force
    }
    Start-Sleep -Seconds 1
}
if (Test-Path -LiteralPath $daemon -PathType Leaf) {
    # This is the only supported way to remove the persistent runtime block.
    & $daemon --recover --state-dir $StateDir
    if ($LASTEXITCODE -ne 0) {
        throw "PClient recovery failed; the service and WFP block were left in place."
    }
}
if ($null -ne $service) {
    & sc.exe delete PClient | Out-Null
}
Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "PClient removed and direct networking restored."
