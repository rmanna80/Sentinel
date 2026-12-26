#Requires -Version 5.1
<#
.SYNOPSIS
    Stops every running copy of the Sentinel server and the everyday agent on this computer.
.DESCRIPTION
    A copy of Sentinel that was started earlier keeps running the code it was started with, even after you
    update. It also keeps the port, so a new server cannot start. This stops them all: copies in other
    PowerShell windows, and hidden copies started at sign-in by scripts\register-startup.ps1.

    Only Sentinel's own processes are stopped. If some other program is using the port, it is named and left
    alone. The sign-in tasks are stopped, not removed; remove them with scripts\unregister-startup.ps1.
#>
param(
    [int]$Port = 8765,
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'

function Say([string]$Text, [string]$Color = 'Gray') {
    if (-not $Quiet) { Write-Host $Text -ForegroundColor $Color }
}

# Sign-in tasks restart themselves, so stop them first or the processes come straight back.
foreach ($name in @('Sentinel Agent', 'Sentinel Server')) {
    $task = Get-ScheduledTask -TaskPath '\Sentinel\' -TaskName $name -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') {
        Stop-ScheduledTask -TaskPath '\Sentinel\' -TaskName $name -ErrorAction SilentlyContinue
        Say "Stopped the sign-in task '$name'."
    }
}

# Match on the command line, never on the port alone: the server and the agent as `uv run ...` starts them,
# and the Python processes underneath. An elevated scan in progress is left to finish.
$pattern = 'sentinel-(server(\.exe)?["'']?\s+serve|agent(\.exe)?["'']?\s+run)'
$mine = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.CommandLine -and $_.CommandLine -match $pattern -and $_.CommandLine -notmatch '--elevated' -and
        $_.ProcessId -ne $PID
    })
$stopped = 0
foreach ($p in $mine) {
    try {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
        $stopped++
    } catch {
        # Already gone (its parent was stopped a moment ago), or it belongs to another user.
    }
}
# The windows scripts\start.ps1 opened stay behind once their program is stopped; close them by their title.
foreach ($w in @(Get-Process -Name powershell -ErrorAction SilentlyContinue |
            Where-Object { $_.Id -ne $PID -and $_.MainWindowTitle -in @('Sentinel server', 'Sentinel agent') })) {
    try { Stop-Process -Id $w.Id -Force -ErrorAction Stop } catch { }
}
if ($stopped -gt 0) {
    Say "Stopped $stopped Sentinel process$(if ($stopped -ne 1) { 'es' })."
    Start-Sleep -Milliseconds 800  # give Windows a moment to release the port
} else {
    Say 'No running copy of Sentinel was found.'
}

# Whatever still holds the port is not Sentinel as far as this script can tell. Name it; do not stop it.
$listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener) {
    $owner = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
    $who = if ($owner) { "$($owner.ProcessName) (process $($listener.OwningProcess))" } else { "process $($listener.OwningProcess)" }
    Write-Warning "Port $Port is still in use by $who. Sentinel did not stop it because it does not look like Sentinel. Close that program, or start Sentinel on another port: scripts\start.ps1 -Port 8766"
    exit 1
}
exit 0
