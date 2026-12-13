# stop_vulnex.ps1
# Gracefully stops all VULNEX processes started by start_vulnex.ps1.
# Reads PIDs from .vulnex_pids.json, stops only those processes,
# and removes the PID file. Handles missing or stale PID files safely.

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

if (-not (Test-Path ".vulnex_pids.json")) {
    Write-Host "PID file not found; nothing to stop."
    exit 0
}

$pids = Get-Content .vulnex_pids.json | ConvertFrom-Json

foreach ($pidInfo in $pids) {
    $pidValue = $pidInfo.PID
    if (Get-Process -Id $pidValue -ErrorAction SilentlyContinue) {
        Write-Host "Stopping PID $pidValue ($($pidInfo.Name))"
        Stop-Process -Id $pidValue -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "PID $pidValue ($($pidInfo.Name)) not running; skipping."
    }
}

Remove-Item .vulnex_pids.json
Write-Host "PID file removed."