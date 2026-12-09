<#
.SYNOPSIS
    Scans NON-test code for suspicious literals that indicate hardcoded/fake behavior.
#>

$patterns = @(
    "mock",
    "fake",
    "demo",
    "simulated",
    "hardcoded",
    "TODO",
    "FIXME",
    "sample_findings",
    "canned",
    "placeholder"
)

$sourceRoots = @(
    (Join-Path $PSScriptRoot "..\backend"),
    (Join-Path $PSScriptRoot "..\frontend\app"),
    (Join-Path $PSScriptRoot "..\extension"),
    $PSScriptRoot
)

$excludeDirPattern = "\\(node_modules|\.venv|__pycache__|\.pytest_cache|tests?|fixtures|lab|\.git|docs[\\/]evidence)(\\|$)"

$excludeExtensions = @(".json", ".lock", ".log", ".txt", ".md", ".bak", ".orig")
$excludeFilePattern = "\\(diagnose_db|check_admin|check_throttle|setup_test_user|reset_admin|t1_test|redteam)[^\\]*$|scan_hardcoded\.ps1$|verify\.ps1$|\.bak[0-9]*$"

$allFiles = @(foreach ($root in $sourceRoots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue
}) | Where-Object {
    $ext = $_.Extension
    $path = $_.FullName
    if ($path -match $excludeDirPattern) { return $false }
    if ($path -match $excludeFilePattern) { return $false }
    if ($ext -in @(".db", ".pyc", ".pyo")) { return $false }
    foreach ($e in $excludeExtensions) {
        if ($ext -eq $e) { return $false }
    }
    return $true
}

$hits = @()

foreach ($file in $allFiles) {
    try {
        $content = Get-Content $file.FullName -Raw -ErrorAction Stop
        foreach ($pattern in $patterns) {
            if ($content -match "(?i)$pattern") {
                $lines = $content -split "`n"
                for ($i = 0; $i -lt $lines.Count; $i++) {
                    if ($lines[$i] -match "(?i)$pattern") {
                        $hits += "[$pattern] $($file.FullName):$($i+1): $($lines[$i].Trim())"
                    }
                }
            }
        }
    } catch {
        # Skip binary/unreadable files
    }
}

if ($hits.Count -gt 0) {
    Write-Host "=== HARDCODED SCAN HITS ==="
    $hits | Sort-Object | Get-Unique | ForEach-Object { Write-Host $_ }
} else {
    Write-Host "=== HARDCODED SCAN: NO HITS ==="
}
