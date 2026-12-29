<#
.SYNOPSIS
    Full local CI-parity audit gate for AdSinkDNS (PowerShell 5.1 & pwsh 7 compatible).
.DESCRIPTION
    Mirrors .github/workflows/ci.yml locally: Rust fmt/clippy/supply-chain/tests,
    Flutter analyze/tests (including packaging & test-isolation contracts),
    Android Gradle unit tests, and scripts/check_parity.ps1.
#>
[CmdletBinding()]
param(
    [switch]$SkipAndroid,
    [switch]$VerifyInstallers
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Push-Location $repoRoot

function Invoke-Gate([string]$Title, [scriptblock]$Action) {
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] $Title (exit $LASTEXITCODE)" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "[PASS] $Title" -ForegroundColor Green
}

try {
    Invoke-Gate "1. Rust Formatting (cargo fmt --check)" {
        cargo fmt --all -- --check
    }

    Invoke-Gate "2. Rust Clippy (-D warnings)" {
        cargo clippy --workspace --all-targets -- -D warnings
    }

    foreach ($tool in @(
        @{ Name = "cargo-deny"; Cmd = { cargo deny check } },
        @{ Name = "cargo-audit"; Cmd = { cargo audit --deny warnings } },
        @{ Name = "cargo-machete"; Cmd = { cargo machete } }
    )) {
        if (Get-Command $tool.Name -ErrorAction SilentlyContinue) {
            Invoke-Gate "3. Supply Chain ($($tool.Name))" $tool.Cmd
        } else {
            Write-Host "[WARN] $($tool.Name) not installed locally; skipping (runs in CI)." -ForegroundColor Yellow
        }
    }

    Invoke-Gate "4. Rust Workspace Tests" {
        cargo test --workspace -- --test-threads=1
    }

    Invoke-Gate "5. Flutter Analyze & Tests" {
        Push-Location (Join-Path $repoRoot "app")
        try {
            flutter analyze
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            flutter test
        } finally {
            Pop-Location
        }
    }

    if (-not $SkipAndroid) {
        Invoke-Gate "6. Android Kotlin Unit Tests" {
            Push-Location (Join-Path $repoRoot "app\android")
            try {
                .\gradlew.bat testDebugUnitTest --no-daemon
            } finally {
                Pop-Location
            }
        }
    }

    Invoke-Gate "7. Parity & DLP Gate (check_parity.ps1)" {
        & (Join-Path $PSScriptRoot "check_parity.ps1") -RepoRoot $repoRoot
    }

    if ($VerifyInstallers) {
        Invoke-Gate "8. Autonomous Installer Verification (verify_installers.ps1)" {
            & (Join-Path $PSScriptRoot "verify_installers.ps1") -Platform All
        }
    }

    Write-Host ""
    Write-Host "ALL AUDIT GATES PASSED." -ForegroundColor Green
} finally {
    Pop-Location
}
