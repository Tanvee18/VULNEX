<##
.SYNOPSIS
    Read-only VULNEX dependency and runtime preflight.

.DESCRIPTION
    Reports executable availability and Docker daemon/image state. It does not
    install software, start services, or contact assessment targets.
#>

$repoRoot = Split-Path -Parent $PSScriptRoot
$checks = @(
    @{ Name = "Python venv"; Command = Join-Path $repoRoot "backend\.venv\Scripts\python.exe"; Probe = @("--version") },
    @{ Name = "Nmap"; Command = Join-Path $repoRoot ".tools\bin\nmap.exe"; Probe = @("--version") },
    @{ Name = "Subfinder"; Command = Join-Path $repoRoot ".tools\bin\subfinder.exe"; Probe = @("-version") },
    @{ Name = "Amass"; Command = Join-Path $repoRoot ".tools\bin\amass.exe"; Probe = @("-version") },
    @{ Name = "Nuclei"; Command = Join-Path $repoRoot ".tools\bin\nuclei.exe"; Probe = @("-version") },
    @{ Name = "Docker CLI"; Command = "docker"; Probe = @("--version") }
)

Write-Host "VULNEX environment preflight (read-only)"
Write-Host "Repository: $repoRoot"
# Match the worker's isolated tool environment so Go scanners do not try to
# create configuration under the user's real profile during the probe.
$toolRuntime = Join-Path $repoRoot ".tools\runtime"
$toolAppData = Join-Path $toolRuntime "appdata"
New-Item -ItemType Directory -Force -Path $toolAppData | Out-Null
$env:HOME = $toolRuntime
$env:USERPROFILE = $toolRuntime
$env:APPDATA = $toolAppData
foreach ($check in $checks) {
    $resolved = $null
    if (Test-Path -LiteralPath $check.Command) {
        $resolved = (Resolve-Path -LiteralPath $check.Command).Path
    } else {
        $command = Get-Command $check.Command -ErrorAction SilentlyContinue
        if ($command) { $resolved = $command.Source }
    }
    if ($resolved) {
        try {
            & $resolved @($check.Probe) *> $null
            if ($LASTEXITCODE -eq 0) { Write-Host ("[OK]   {0}: {1} (runnable)" -f $check.Name, $resolved) }
            else { Write-Host ("[WARN] {0}: found but version probe exited {1}" -f $check.Name, $LASTEXITCODE) }
        } catch { Write-Host ("[WARN] {0}: found but could not run version probe" -f $check.Name) }
    }
    else { Write-Host ("[MISS] {0}: not found" -f $check.Name) }
}

$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($docker) {
    $server = & docker info --format '{{.ServerVersion}}' 2>$null
    if ($LASTEXITCODE -eq 0 -and $server) {
        Write-Host "[OK]   Docker daemon: $server"
        foreach ($image in @("projectdiscovery/nuclei:v3.11.1", "zaproxy/zap-stable:2.17.1")) {
            $id = & docker image inspect $image --format '{{.Id}}' 2>$null
            if ($LASTEXITCODE -eq 0 -and $id) { Write-Host ("[OK]   Docker image: {0}" -f $image) }
            else { Write-Host ("[MISS] Docker image: {0}" -f $image) }
        }
    } else {
        Write-Host "[MISS] Docker daemon: not running or inaccessible"
    }
}

Write-Host "No software was installed and no target was contacted."
