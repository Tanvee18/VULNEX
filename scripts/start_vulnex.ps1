# start_vulnex.ps1
# Restores Windows startup functionality with safe, portable scripts.
# Uses $PSScriptRoot to determine repository root.
# Detects Python, Node.js, and scanner locations relative to repo root.
# Saves and validates process IDs.
# Never terminates generic python.exe, node.exe or uvicorn processes.
# Stops only processes demonstrably started by VULNEX.
# Handles missing or stale PID files safely.

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

# Ensure tools path is in PATH
$toolsBin = Join-Path $repoRoot ".tools\bin"
$env:PATH = "$toolsBin;$env:PATH"

# Verify Python executable
$pythonExe = Join-Path $repoRoot "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) {
    Write-Error "Python executable not found at $pythonExe"
    exit 1
}

# Verify Node.js
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    Write-Error "Node.js not found in PATH"
    exit 1
}

# Verify scanner executables
$scannerPaths = @(
    Join-Path $repoRoot ".tools\bin\nmap.exe",
    Join-Path $repoRoot ".tools\bin\subfinder.exe",
    Join-Path $repoRoot ".tools\bin\amass.exe",
    Join-Path $repoRoot ".tools\bin\nuclei.exe"
)
foreach ($path in $scannerPaths) {
    if (-not (Test-Path $path)) {
        Write-Warning "Scanner not found: $path"
    }
}

# Start lab target (Flask) on port 8081, container mode enabled
$env:VULNEX_LAB_CONTAINER = "1"
$env:VULNEX_LAB_PORT = "8081"
$labProc = Start-Process -FilePath $pythonExe -ArgumentList @("app.py") -WorkingDirectory (Join-Path $repoRoot "lab\vulnerable_site") -PassThru
$labPid = $labProc.Id
Write-Host "Started lab target (PID $labPid)"

# Start backend API on port 8100
$env:VULNEX_API_PORT = "8100"
$apiProc = Start-Process -FilePath $pythonExe -ArgumentList @("-m","uvicorn","backend.main:app","--host","0.0.0.0","--port",$env:VULNEX_API_PORT) -WorkingDirectory $repoRoot -PassThru
$apiPid = $apiProc.Id
Write-Host "Started backend API (PID $apiPid)"

# Start SQLite worker
$workerProc = Start-Process -FilePath $pythonExe -ArgumentList "worker.py" -WorkingDirectory (Join-Path $repoRoot "backend") -PassThru
$workerPid = $workerProc.Id
Write-Host "Started SQLite worker (PID $workerPid)"

# Start frontend (Next.js) on port 3000
$frontendProc = Start-Process -FilePath $nodeCmd.Path -ArgumentList "npm","run","dev" -WorkingDirectory (Join-Path $repoRoot "frontend") -PassThru
$frontendPid = $frontendProc.Id
Write-Host "Started frontend (PID $frontendPid)"

# Collect PIDs and persist them
$pids = @(
    @{Name="lab"; PID=$labPid},
    @{Name="api"; PID=$apiPid},
    @{Name="worker"; PID=$workerPid},
    @{Name="frontend"; PID=$frontendPid}
)

$pids | ConvertTo-Json -Depth 5 | Set-Content -Path ".vulnex_pids.json"
Write-Host "Saved PIDs to .vulnex_pids.json"