# PowerShell 5.1 Compatible Verification Script
$PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Join-Path $PSScriptRoot '..' # Assumes script is in scripts/

# --- Configuration ---
$venvPath = Join-Path $rootDir 'backend\.venv\Scripts\python.exe'
$outputFile = Join-Path $rootDir 'docs\evidence\phase-1\verify-$(Get-Date -Format "yyyy-MM-dd-HH-mm-ss").txt'
$baselineFile = Join-Path $rootDir 'docs\openapi_before.json'
$pyScript = Join-Path $rootDir 'scripts\export_openapi.py'

# --- Global State ---
$global:LASTEXITCODE = 0
$script:failures = 0
$global:LASTOUTPUT = ""

# --- Helper Function ---
function Run-Step {
    param(
        [Parameter(Mandatory=$true)]$description,
        [Parameter(Mandatory=$true)]$scriptBlock
    )
    $global:LASTEXITCODE = 0
    $global:LASTOUTPUT = ""
    Write-Host "=== Running: $description ==="

    try {
        # Run scriptblock and capture output/exit code
        $result = Invoke-Expression $scriptBlock 2>&1
        $global:LASTOUTPUT = $result -join "`n"
        $global:LASTEXITCODE = $LASTEXITCODE
    } catch {
        $global:LASTOUTPUT = $_.Exception.Message
        $global:LASTEXITCODE = 1
    }

    # Append output and capture exit code
    Add-Content -Path $outputFile -Value "`n--- $description ---`n" -Encoding UTF8
    Add-Content -Path $outputFile -Value $global:LASTOUTPUT -Encoding UTF8

    if ($global:LASTEXITCODE -ne 0) {
        $script:failures++
        Write-Host "!!! FAILED: $description (Exit Code: $global:LASTEXITCODE) !!!" -ForegroundColor Red
    } else {
        Write-Host "+++ PASSED: $description (Exit Code: $global:LASTEXITCODE) +++" -ForegroundColor Green
    }
}

# --- Execution Block ---

# 1. Git status and diff
Run-Step "Git Status and Branch" { git status --short; git branch --show-current }

# 2. Test execution
Run-Step "Backend Pytest Run" { & $venvPath -m pytest -q -rs backend\tests }

# 3. Lint and Build
Run-Step "Frontend Lint" { npm.cmd run lint }
Run-Step "Frontend Build" { npm.cmd run build }

# 4. OpenAPI Export
$currentOpenAPIPath = Join-Path $rootDir 'docs\openapi_current.json'
Run-Step "OpenAPI Export" { & $venvPath $pyScript $currentOpenAPIPath }

# 5. OpenAPI Diff
Run-Step "OpenAPI Diff Check" { python scripts/openapi_diff.py $baselineFile $currentOpenAPIPath }

# 6. Hardcoded Scan
Run-Step "Hardcoded Scan" { scripts/scan_hardcoded.ps1 }

# 7. Final Summary
Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "FAILED STEPS: $script:failures" -ForegroundColor Red
Write-Host "Evidence path: $outputFile" -ForegroundColor Cyan
if ($script:failures -gt 0) {
    exit 1
}