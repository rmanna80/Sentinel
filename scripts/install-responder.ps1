#Requires -Version 5.1
<#
.SYNOPSIS
    Installs the Sentinel Responder: the program that can cut this computer off the network. Run as
    administrator. This is a deliberate, separate step; nothing else in Sentinel installs it.
.DESCRIPTION
    Sentinel's agent only reads. The fail-safe needs something that can act, and that is this: a small
    program that runs in the background with administrator rights and can do exactly two things, switch
    every network adapter off and switch the same ones back on, when the Sentinel server ON THIS COMPUTER
    tells it to. It accepts no other instruction and talks to nothing but 127.0.0.1.

    What this script does:
      1. Checks the protected copy of Sentinel exists (scripts\install-elevated-agent.ps1 makes it).
      2. Issues the responder a credential and stores it where only administrators can read it.
      3. Registers a background task, "Sentinel Responder", that starts with Windows and runs as SYSTEM.

    Installing it does NOT arm the fail-safe. After this, Sentinel can isolate the computer when you press
    Isolate. It acts by itself only if you also switch "Armed" on in the dashboard.

    Remove it again with scripts\uninstall-responder.ps1.
    If the computer is ever left isolated and Sentinel will not start: scripts\release-isolation.ps1.
#>
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell window (right-click PowerShell > Run as administrator).'
}

$repo = Split-Path -Parent $PSScriptRoot
$dest = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Sentinel'
$launcher = Join-Path $dest 'responder-run.ps1'
if (-not (Test-Path $launcher)) {
    throw "The protected copy of Sentinel is missing or older than the responder. Run scripts\install-elevated-agent.ps1 first, then this again."
}
$uv = (Get-Command uv -ErrorAction Stop).Source

# 1. A folder only administrators and SYSTEM can read: it holds the credential and, during an isolation,
#    the list of adapters to switch back on.
$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Sentinel\responder'
New-Item -ItemType Directory -Force -Path $state | Out-Null
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)   # no inherited permissions
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {   # SYSTEM, Administrators
    $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -Path $state -AclObject $acl

# 2. The credential. The server keeps only its hash; this file is the only copy.
$token = Join-Path $state 'token'
if (Test-Path $token) { Remove-Item -Force $token }
Push-Location $repo
try {
    & $uv run sentinel-server responder-token --out $token
    if ($LASTEXITCODE -ne 0) { throw 'Could not issue the responder credential. Is this the folder Sentinel runs from?' }
} finally {
    Pop-Location
}

# 3. The background task. SYSTEM, so it needs no signed-in user and survives sign-out; started with Windows.
$powershell = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $powershell `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$launcher`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
$who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskPath '\Sentinel\' -TaskName 'Sentinel Responder' -Action $action -Trigger $trigger `
    -Settings $settings -Principal $who -Force `
    -Description 'Sentinel fail-safe: can switch network adapters off and back on when the Sentinel server on this computer says so. Nothing else.' | Out-Null
Start-ScheduledTask -TaskPath '\Sentinel\' -TaskName 'Sentinel Responder'

Write-Host ''
Write-Host 'The Sentinel Responder is installed and running.' -ForegroundColor Green
Write-Host '  It is NOT armed: it acts only when you press Isolate in the dashboard.'
Write-Host '  Next: open Sentinel > Always-on protection and run the DRILL. It disconnects this computer for'
Write-Host '  60 seconds and reconnects it, which proves both halves work here before you rely on it.'
Write-Host '  If the computer is ever stuck offline:  scripts\release-isolation.ps1  (as administrator)'
