param(
    [switch]$StartLab,
    [string]$DatabasePath
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$backendDir = Join-Path $repoRoot "backend"
$frontendDir = Join-Path $repoRoot "frontend"
$runtimeDir = Join-Path $repoRoot ".vulnex-runtime"
$manifestPath = Join-Path $runtimeDir "processes.json"
$logDir = Join-Path $runtimeDir "logs"

function Test-PortAvailable([int]$Port) {
    $probe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
    try {
        $probe.Start()
        return $true
    } catch [System.Net.Sockets.SocketException] {
        return $false
    } finally {
        $probe.Stop()
    }
}

function Stop-OwnedProcess($Record) {
    $process = Get-Process -Id ([int]$Record.ProcessId) -ErrorAction SilentlyContinue
    if (-not $process) { return }
    try {
        $sameExecutable = $process.Path -and ($process.Path -ieq $Record.ExecutablePath)
        $sameStartTime = $process.StartTime.ToUniversalTime().Ticks -eq [long]$Record.StartTimeTicks
    } catch {
        Write-Warning "Could not validate PID $($Record.ProcessId); leaving it running."
        return
    }
    if (-not ($sameExecutable -and $sameStartTime)) {
        Write-Warning "PID $($Record.ProcessId) no longer matches the VULNEX process record; leaving it running."
        return
    }
    Stop-Process -Id $process.Id -ErrorAction Stop
    if (-not $process.WaitForExit(5000)) {
        $process.Refresh()
        try {
            if ($process.Path -ieq $Record.ExecutablePath -and
                $process.StartTime.ToUniversalTime().Ticks -eq [long]$Record.StartTimeTicks) {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
            }
        } catch {
            Write-Warning "Could not safely finish stopping PID $($Record.ProcessId)."
        }
    }
}

if (Test-Path $manifestPath) {
    throw "A VULNEX process manifest already exists at $manifestPath. Use scripts/stop_vulnex.ps1 or inspect it before starting another copy."
}

$requiredPorts = @(8100, 3000)
if ($StartLab) { $requiredPorts += 5005 }
$busyPorts = foreach ($port in $requiredPorts) {
    if (-not (Test-PortAvailable $port)) { $port }
}
if ($busyPorts) {
    $details = ($busyPorts | ForEach-Object { "port $_" }) -join "; "
    throw "VULNEX was not started because a required loopback port is already in use ($details). Reuse the existing service or stop it from the terminal that started it. No process was stopped."
}

$pythonExe = Join-Path $backendDir ".venv\Scripts\python.exe"
$nodeCommand = Get-Command node.exe -ErrorAction SilentlyContinue
$nextCli = Join-Path $frontendDir "node_modules\next\dist\bin\next"
if (-not (Test-Path $pythonExe)) { throw "Backend virtual environment is missing: $pythonExe. Follow the README setup first." }
if (-not $nodeCommand -or -not (Test-Path $nextCli)) { throw "Node.js or the installed Next.js CLI is missing. Follow the README setup first." }
if ($StartLab) {
    $labPython = Join-Path $repoRoot "lab\VULNEX_Vulnerable_Web_Lab\.venv\Scripts\python.exe"
    if (-not (Test-Path $labPython)) { throw "The optional lab virtual environment is missing: $labPython. Follow the lab README before using -StartLab." }
    & $labPython -c "import flask" 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Flask is missing from the lab virtual environment. Install lab\VULNEX_Vulnerable_Web_Lab\requirements.txt before using -StartLab." }
}

New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$records = [System.Collections.Generic.List[object]]::new()
$environmentNames = @("NEXT_PUBLIC_API_URL", "VULNEX_FRONTEND_ORIGINS", "VULNEX_DB", "VULNEX_HOME", "VULNEX_LAB_CONTAINER", "VULNEX_LAB_PORT")
$savedEnvironment = @{}
foreach ($name in $environmentNames) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, "Process") }

function Start-LoggedProcess([string]$Name, [string]$Executable, [string]$Arguments, [string]$WorkingDirectory) {
    $stdout = Join-Path $logDir "$Name.out.log"
    $stderr = Join-Path $logDir "$Name.err.log"
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory `
        -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    Start-Sleep -Milliseconds 200
    if ($process.HasExited) { throw "$Name exited during startup. See $stderr" }
    $records.Add([pscustomobject]@{
        Name = $Name
        ProcessId = $process.Id
        ExecutablePath = $Executable
        StartTimeTicks = $process.StartTime.ToUniversalTime().Ticks
        Arguments = $Arguments
    })
    $records | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8
    Write-Host "Started $Name (PID $($process.Id)); logs: $stdout and $stderr"
}

function Wait-Http([string]$Uri, [int]$TimeoutSeconds) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        try {
            $response = Invoke-WebRequest -Uri $Uri -TimeoutSec 2 -UseBasicParsing
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) { return }
        } catch { Start-Sleep -Milliseconds 500 }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Service did not become ready at $Uri. Check the VULNEX runtime logs."
}

try {
    $env:VULNEX_FRONTEND_ORIGINS = "http://localhost:3000,http://127.0.0.1:3000"
    if ($DatabasePath) {
        $env:VULNEX_DB = [IO.Path]::GetFullPath($DatabasePath)
        $env:VULNEX_HOME = Join-Path $runtimeDir "isolated-home"
        New-Item -ItemType Directory -Path $env:VULNEX_HOME -Force | Out-Null
    }
    Start-LoggedProcess "api" $pythonExe "-m uvicorn main:app --host 127.0.0.1 --port 8100" $backendDir
    Wait-Http "http://127.0.0.1:8100/health" 20

    Start-LoggedProcess "worker" $pythonExe "worker.py" $backendDir
    Start-Sleep -Milliseconds 500
    $worker = Get-Process -Id ([int]$records[$records.Count - 1].ProcessId) -ErrorAction SilentlyContinue
    if (-not $worker) { throw "Assessment worker exited during startup. Check $logDir\worker.err.log" }

    $env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8100"
    Start-LoggedProcess "frontend" $nodeCommand.Source "`"$nextCli`" dev --hostname 127.0.0.1 --port 3000" $frontendDir
    Wait-Http "http://127.0.0.1:3000/dashboard" 45

    if ($StartLab) {
        $env:VULNEX_LAB_CONTAINER = "0"
        $env:VULNEX_LAB_PORT = "5005"
        Start-LoggedProcess "lab" $labPython "app.py" (Join-Path $repoRoot "lab\VULNEX_Vulnerable_Web_Lab")
        Wait-Http "http://127.0.0.1:5005/health" 20
    }

    Write-Host "VULNEX is ready: http://localhost:3000/dashboard"
    Write-Host "API health: http://127.0.0.1:8100/health"
    Write-Host "Assessment worker is running. Active jobs will be processed from the configured SQLite database."
    if ($StartLab) { Write-Host "Local training lab: http://127.0.0.1:5005 (loopback only)" }
    Write-Host "To stop only these recorded VULNEX processes, run: .\scripts\stop_vulnex.ps1"
} catch {
    Write-Host "Startup failed: $_" -ForegroundColor Red
    if ($records.Count -gt 0) {
        for ($index = $records.Count - 1; $index -ge 0; $index--) {
            Stop-OwnedProcess $records[$index]
        }
    }
    if ($records.Count -gt 0) {
        Write-Warning "Review the VULNEX process manifest at $manifestPath before retrying."
    } else {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
    throw
} finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], "Process")
    }
}
