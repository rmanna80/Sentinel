#Requires -Version 5.1
<#
.SYNOPSIS
    Reconnects this computer after a Sentinel isolation, without needing Sentinel to be running.
    Run as administrator.
.DESCRIPTION
    The way back that depends on nothing else. During an isolation the responder writes down the network
    adapters it switched off. This script switches those back on. If that list is missing or unreadable it
    offers to switch on every adapter that is currently disabled, and asks first, because an adapter you
    had disabled on purpose would be switched on too.

    It changes nothing except enabling network adapters.
#>
param([switch]$All)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell window (right-click PowerShell > Run as administrator).'
}

$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Sentinel\responder'
$record = Join-Path $state 'isolation.json'
$names = @()
if (Test-Path $record) {
    try {
        $names = @((Get-Content -Raw -Path $record | ConvertFrom-Json).adapters)
    } catch {
        Write-Warning 'The record of what was switched off could not be read.'
    }
}

if ($names.Count -eq 0) {
    $disabled = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Disabled' } | Select-Object -ExpandProperty Name)
    if (-not (Test-Path $record) -and -not $All) {
        Write-Host 'Sentinel has no isolation on record for this computer. Nothing was changed.'
        if ($disabled.Count -gt 0) {
            Write-Host "Disabled adapters right now: $($disabled -join ', ')"
            Write-Host 'To switch all of them on anyway:  scripts\release-isolation.ps1 -All'
        }
        exit 0
    }
    if ($disabled.Count -eq 0) {
        Write-Host 'No network adapter is disabled.'
        if (Test-Path $record) { Remove-Item -Force $record }
        exit 0
    }
    Write-Host "These adapters are disabled: $($disabled -join ', ')"
    $answer = Read-Host 'Switch ALL of them on? Type yes to continue'
    if ($answer -ne 'yes') { Write-Host 'Nothing was changed.'; exit 1 }
    $names = $disabled
}

$failed = @()
foreach ($name in $names) {
    try {
        Enable-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop
        Write-Host "Switched on: $name"
    } catch {
        $failed += $name
        Write-Warning "Could not switch on '$name': $($_.Exception.Message)"
    }
}
if ($failed.Count -eq 0) {
    if (Test-Path $record) { Remove-Item -Force $record }
    Write-Host 'This computer is reconnected.' -ForegroundColor Green
    Write-Host 'If Sentinel still shows it as isolated, press Reconnect there once; it will find nothing left to do.'
    exit 0
}
Write-Warning "Still off: $($failed -join ', '). Open Settings > Network & internet > Advanced network settings and enable them there."
exit 1
