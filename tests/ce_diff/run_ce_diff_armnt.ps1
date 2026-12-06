param(
    [string]$OutFile = (Join-Path $PSScriptRoot 'wcecl_diff_out.jsonl'),
    [string]$Profile = 'armnt_wcecl',
    [string]$Group = ''
)

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
$Launcher = Join-Path $ScriptDir 'pelauncher_cli.exe'
$Exe = Join-Path $ScriptDir 'ce_diff_probe.exe'

if (-not (Test-Path -LiteralPath $Launcher)) {
    Write-Host "[ERROR] pelauncher_cli.exe not found: $Launcher"
    exit 1
}
if (-not (Test-Path -LiteralPath $Exe)) {
    Write-Host "[ERROR] ce_diff_probe.exe not found: $Exe"
    exit 1
}

if (Test-Path -LiteralPath $OutFile) {
    Remove-Item -LiteralPath $OutFile -Force
}

$AppArgs = @('--no-ui', '--profile', $Profile, '--out', $OutFile)
if ($Group -ne '') {
    $AppArgs += @('--group', $Group)
}

Write-Host "=== Running ce_diff_probe on ARMNT ==="
& $Launcher --quiet $Exe @AppArgs
$rc = $LASTEXITCODE

if (Test-Path -LiteralPath $OutFile) {
    $lines = Get-Content -LiteralPath $OutFile -Encoding UTF8
    $caseCount = ($lines | Where-Object { $_ -match '"type":"case"' }).Count
    $failLines = $lines | Where-Object { $_ -match '"type":"case"' -and $_ -match '"ok":0' }
    Write-Host "JSONL written: $OutFile (cases=$caseCount, self_fail=$($failLines.Count))"
    foreach ($fl in $failLines) {
        Write-Host "  [FAIL_CASE] $fl"
    }
    $summary = $lines | Where-Object { $_ -match '"type":"summary"' } | Select-Object -Last 1
    if ($summary) {
        Write-Host "Summary: $summary"
    }
} else {
    Write-Host "[ERROR] Output JSONL not produced: $OutFile"
    exit 1
}

exit $rc
