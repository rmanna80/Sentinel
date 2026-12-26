#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the Sentinel Responder. Run as administrator. If the computer is isolated, it is reconnected first.
#>
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell window.'
}
& (Join-Path $PSScriptRoot 'release-isolation.ps1')
$task = Get-ScheduledTask -TaskPath '\Sentinel\' -TaskName 'Sentinel Responder' -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskPath '\Sentinel\' -TaskName 'Sentinel Responder' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskPath '\Sentinel\' -TaskName 'Sentinel Responder' -Confirm:$false
    Write-Host 'Removed the Sentinel Responder task.'
} else {
    Write-Host 'The Sentinel Responder task was not installed.'
}
$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Sentinel\responder'
if (Test-Path (Join-Path $state 'token')) {
    Remove-Item -Force (Join-Path $state 'token')
    Write-Host 'Removed its credential. Sentinel can no longer change the network on this computer.'
}
Write-Host 'In the dashboard, switch the fail-safe to not armed; it has nothing to act with now.'
