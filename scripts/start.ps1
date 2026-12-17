#Requires -Version 5.1
<#
.SYNOPSIS
    Starts Sentinel fresh: stops any older copy, then starts the server and the agent and opens the dashboard.
.DESCRIPTION
    One command instead of three windows and a list of things to remember:

      1. Stops every running copy of Sentinel (scripts\stop.ps1), so nothing old keeps the port or keeps
         running last week's code.
      2. With -Update: fetches the latest version first.
      3. Installs what the current version needs (uv sync) and rebuilds the dashboard if it is out of date.
      4. Starts the server in its own window and waits until it answers.
      5. Starts the agent in its own window (as you, without administrator rights).
      6. Opens the dashboard in your browser.

    Nothing here needs administrator rights, and the server still listens on this computer only (127.0.0.1).
.PARAMETER Update
    Run `git pull` first. Skipped with a warning if the repository has local changes or is not on main.
.PARAMETER Telemetry
    Start the agent with live Sentinel X monitoring (sentinel-agent run --telemetry).
.PARAMETER NoBrowser
    Do not open the dashboard.
.EXAMPLE
    scripts\start.ps1
.EXAMPLE
    scripts\start.ps1 -Update
#>
param(
    [int]$Port = 8765,
    [switch]$Update,
    [switch]$Telemetry,
    [switch]$NoBrowser
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

function Step([string]$Text) { Write-Host "`n$Text" -ForegroundColor Cyan }

# Windows PowerShell 5.1 turns anything a program writes to its error stream into a script-stopping error once
# that stream is redirected. Ask git quietly with that behaviour switched off, and return nothing on failure.
function Ask-Git([string[]]$GitArgs) {
    $ErrorActionPreference = 'SilentlyContinue'
    $out = & git @GitArgs 2>$null
    if ($LASTEXITCODE -ne 0) { return '' }
    return ("$out").Trim()
}

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw 'uv was not found. Install it (https://docs.astral.sh/uv/), then open a new PowerShell window.'
}

Step '1. Stopping any copy of Sentinel that is already running'
& (Join-Path $PSScriptRoot 'stop.ps1') -Port $Port
if ($LASTEXITCODE -ne 0) { exit 1 }

if ($Update) {
    Step '2. Getting the latest version'
    $branch = Ask-Git @('rev-parse', '--abbrev-ref', 'HEAD')
    $dirty = Ask-Git @('status', '--porcelain')
    if ($branch -ne 'main') {
        Write-Warning "Not updating: this copy is on '$branch', not 'main'. Run 'git checkout main' first if you want the latest."
    } elseif ($dirty) {
        Write-Warning 'Not updating: there are local changes in this folder. Starting the version that is here.'
    } else {
        git pull --ff-only
        if ($LASTEXITCODE -ne 0) { Write-Warning 'git pull did not succeed. Starting the version that is here.' }
    }
}

Step '3. Installing what this version needs'
uv sync
if ($LASTEXITCODE -ne 0) { throw "uv sync failed (exit $LASTEXITCODE)" }

# The server shows the dashboard that was last BUILT, not the one in the source folder. Record which source
# the build came from, and rebuild when the source has moved on. This is what an old-looking dashboard after
# an update comes down to.
$static = Join-Path $repo 'packages\server\src\sentinel_server\static'
$stamp = Join-Path $static 'built-from.txt'
$source = Ask-Git @('rev-parse', 'HEAD:web')
$built = if (Test-Path $stamp) { (Get-Content $stamp -Raw).Trim() } else { '' }
if (-not (Test-Path (Join-Path $static 'index.html')) -or ($source -and $source -ne $built)) {
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Write-Host 'The dashboard is out of date; rebuilding it (about a minute)...'
        & (Join-Path $PSScriptRoot 'build-web.ps1')
        if ($LASTEXITCODE -ne 0) { throw 'Building the dashboard failed.' }
    } elseif (Test-Path (Join-Path $static 'index.html')) {
        Write-Warning 'The dashboard is older than this version of Sentinel, and Node.js is not installed to rebuild it. Install Node.js LTS (winget install --id OpenJS.NodeJS.LTS -e) and run this again.'
    } else {
        throw 'The dashboard has never been built and Node.js is not installed. Install Node.js LTS (winget install --id OpenJS.NodeJS.LTS -e), open a new PowerShell window and run this again.'
    }
} else {
    Write-Host 'The dashboard is up to date.'
}

# Each part gets its own window so its messages stay readable and closing the window stops that part.
$powershell = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
function Start-Part([string]$Title, [string]$Command) {
    $script = "`$host.UI.RawUI.WindowTitle = '$Title'; Set-Location -LiteralPath '$($repo -replace "'", "''")'; $Command"
    # Passed encoded so a folder name with spaces or quotes cannot change what runs.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    Start-Process -FilePath $powershell -WorkingDirectory $repo -WindowStyle Minimized `
        -ArgumentList @('-NoProfile', '-NoExit', '-EncodedCommand', $encoded) | Out-Null
}

Step '4. Starting the server'
Start-Part 'Sentinel server' "uv run sentinel-server serve --port $Port"
$url = "http://127.0.0.1:$Port"
$up = $false
foreach ($attempt in 1..60) {
    Start-Sleep -Seconds 1
    try {
        $r = Invoke-WebRequest -Uri "$url/api/health" -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200) { $up = $true; break }
    } catch {
        # Not answering yet.
    }
}
if (-not $up) {
    throw "The server did not start within a minute. Look at the window titled 'Sentinel server' (minimised on the taskbar) for the reason."
}
Write-Host "The server is answering on $url" -ForegroundColor Green

Step '5. Starting the agent'
$agentCommand = if ($Telemetry) { 'uv run sentinel-agent run --telemetry' } else { 'uv run sentinel-agent run' }
Start-Part 'Sentinel agent' $agentCommand

if (-not $NoBrowser) {
    Step '6. Opening the dashboard'
    Start-Process $url
}

Write-Host "`nSentinel is running." -ForegroundColor Green
Write-Host "  Dashboard:  $url"
Write-Host "  Two minimised windows are on the taskbar: 'Sentinel server' and 'Sentinel agent'."
Write-Host '  Stop everything with:  scripts\stop.ps1'
Write-Host "  If the browser shows an old page, press Ctrl+F5 once."
