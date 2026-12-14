$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$runtimeDir = Join-Path $repoRoot ".vulnex-runtime"
$manifestPath = Join-Path $runtimeDir "processes.json"

if (-not (Test-Path $manifestPath)) {
    Write-Host "No VULNEX startup manifest found; no processes were stopped."
    exit 0
}

$records = @(Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json)
for ($index = $records.Count - 1; $index -ge 0; $index--) {
    $record = $records[$index]
    $process = Get-Process -Id ([int]$record.ProcessId) -ErrorAction SilentlyContinue
    if (-not $process) {
        Write-Host "$($record.Name) PID $($record.ProcessId) is already stopped."
        continue
    }
    try {
        $sameExecutable = $process.Path -and ($process.Path -ieq $record.ExecutablePath)
        $sameStartTime = $process.StartTime.ToUniversalTime().Ticks -eq [long]$record.StartTimeTicks
    } catch {
        Write-Warning "Could not validate PID $($record.ProcessId); leaving it running."
        continue
    }
    if (-not ($sameExecutable -and $sameStartTime)) {
        Write-Warning "PID $($record.ProcessId) no longer matches the VULNEX record; leaving it running."
        continue
    }

    Stop-Process -Id $process.Id -ErrorAction Stop
    if (-not $process.WaitForExit(5000)) {
        $process.Refresh()
        try {
            if ($process.Path -ieq $record.ExecutablePath -and
                $process.StartTime.ToUniversalTime().Ticks -eq [long]$record.StartTimeTicks) {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
            }
        } catch {
            Write-Warning "Could not safely finish stopping PID $($record.ProcessId)."
        }
    }
    Write-Host "Stopped VULNEX $($record.Name) (PID $($record.ProcessId))."
}

Remove-Item -LiteralPath $manifestPath -Force
Write-Host "VULNEX runtime manifest removed. Logs remain in $runtimeDir\logs."
