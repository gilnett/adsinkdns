<#
.SYNOPSIS
    Verifies cross-layer version parity, FFI contract integrity, catalog doc parity,
    and absence of hardcoded personal paths in AdSinkDNS.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$failures = [System.Collections.Generic.List[string]]::new()
$warnings = [System.Collections.Generic.List[string]]::new()

function Add-Failure([string]$Message) {
    Write-Host "[FAIL] $Message" -ForegroundColor Red
    $failures.Add($Message)
}

function Add-Warning([string]$Message) {
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
    $warnings.Add($Message)
}

function Add-Pass([string]$Message) {
    Write-Host "[PASS] $Message" -ForegroundColor Green
}

# 1. Cross-platform version parity
$versionTargets = @(
    @{ Name = "core/Cargo.toml"; Path = "core\Cargo.toml"; Pattern = '(?m)^version\s*=\s*"([^"]+)"' },
    @{ Name = "bridge/Cargo.toml"; Path = "bridge\Cargo.toml"; Pattern = '(?m)^version\s*=\s*"([^"]+)"' },
    @{ Name = "app/pubspec.yaml"; Path = "app\pubspec.yaml"; Pattern = '(?m)^version:\s*([0-9]+\.[0-9]+\.[0-9]+)(?:\+[0-9]+)?' },
    @{ Name = "app/lib/main.dart"; Path = "app\lib\main.dart"; Pattern = "_appVersion\s*=\s*'([^']+)'" },
    @{ Name = "app/lib/src/rust/api/dto.dart (default)"; Path = "app\lib\src\rust\api\dto.dart"; Pattern = "this\.appVersion\s*=\s*'([^']+)'" },
    @{ Name = "app/lib/src/rust/api/dto.dart (fromJson)"; Path = "app\lib\src\rust\api\dto.dart"; Pattern = "json\['appVersion'\]\s*\?\?\s*'([^']+)'" },
    @{ Name = "tests_e2e_v02/flutter_e2e/pubspec.lock"; Path = "tests_e2e_v02\flutter_e2e\pubspec.lock"; Pattern = 'adsinkdns_app:[\s\S]*?version:\s*"([0-9]+\.[0-9]+\.[0-9]+)(?:\+[0-9]+)?"' }
)

$foundVersions = @{}
foreach ($target in $versionTargets) {
    $fullPath = Join-Path $RepoRoot $target.Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        Add-Failure "Missing version target file: $($target.Path)"
        continue
    }
    $content = Get-Content -LiteralPath $fullPath -Raw -Encoding UTF8
    $match = [regex]::Match($content, $target.Pattern)
    if (-not $match.Success) {
        Add-Failure "Could not extract version from $($target.Name) ($($target.Path))"
    } else {
        $foundVersions[$target.Name] = $match.Groups[1].Value
    }
}

$uniqueVersions = @($foundVersions.Values | Sort-Object -Unique)
if ($uniqueVersions.Count -eq 1) {
    Add-Pass "Version parity OK across all $($foundVersions.Count) targets ($($uniqueVersions[0]))."
} else {
    $detail = ($foundVersions.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ", "
    Add-Failure "Version drift detected: $detail"
}

# 2. FFI contract parity (bridge/ffi_contract.json vs bridge/src/ffi_c_api.rs)
$contractPath = Join-Path $RepoRoot "bridge\ffi_contract.json"
$ffiPath = Join-Path $RepoRoot "bridge\src\ffi_c_api.rs"
if (-not (Test-Path -LiteralPath $contractPath -PathType Leaf)) {
    Add-Failure "Missing bridge/ffi_contract.json"
} elseif (-not (Test-Path -LiteralPath $ffiPath -PathType Leaf)) {
    Add-Failure "Missing bridge/src/ffi_c_api.rs"
} else {
    $contract = Get-Content -LiteralPath $contractPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $ffiSrc = Get-Content -LiteralPath $ffiPath -Raw -Encoding UTF8
    $srcActions = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($m in [regex]::Matches($ffiSrc, '(?m)^\s*"([a-z0-9_]+)"\s*=>\s*\{')) {
        $null = $srcActions.Add($m.Groups[1].Value)
    }
    $contractActions = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($a in $contract.actions) {
        $null = $contractActions.Add([string]$a)
    }
    $missingInContract = @($srcActions | Where-Object { -not $contractActions.Contains($_) } | Sort-Object)
    $extraInContract = @($contractActions | Where-Object { -not $srcActions.Contains($_) } | Sort-Object)
    if ($missingInContract.Count -eq 0 -and $extraInContract.Count -eq 0) {
        Add-Pass "FFI contract parity OK ($($contractActions.Count) actions matched)."
    } else {
        if ($missingInContract.Count -gt 0) {
            Add-Failure "Actions in ffi_c_api.rs missing from bridge/ffi_contract.json: $($missingInContract -join ', ')"
        }
        if ($extraInContract.Count -gt 0) {
            Add-Failure "Actions in bridge/ffi_contract.json missing from ffi_c_api.rs: $($extraInContract -join ', ')"
        }
    }
}

# 3. Filter catalog count parity (core/src/dns/filter.rs vs docs/ARCHITECTURE.md)
$filterPath = Join-Path $RepoRoot "core\src\dns\filter.rs"
$archPath = Join-Path $RepoRoot "docs\ARCHITECTURE.md"
if ((Test-Path -LiteralPath $filterPath) -and (Test-Path -LiteralPath $archPath)) {
    $filterSrc = Get-Content -LiteralPath $filterPath -Raw -Encoding UTF8
    $refIds = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($m in [regex]::Matches($filterSrc, '(?m)^\s*id:\s*(\d+),')) {
        $null = $refIds.Add([int]$m.Groups[1].Value)
    }
    $maxRef = ($refIds | Measure-Object -Maximum).Maximum
    $archSrc = Get-Content -LiteralPath $archPath -Raw -Encoding UTF8
    if ($maxRef -ge 14 -and $archSrc -match 'REF #1\.\.#5\b') {
        Add-Warning "docs/ARCHITECTURE.md still references stale 'REF #1..#5' while core defines up to REF #$maxRef."
    } else {
        Add-Pass "Catalog reference check OK (core max REF #$maxRef)."
    }
}

# 4. Hardcoded personal paths check across tracked source & scripts
$personalPathRegex = '(?i)([A-Z]:\\Users\\[A-Za-z0-9._-]+\\|/home/[A-Za-z0-9._-]+/)'
$scanFiles = @(
    Get-ChildItem -Path $RepoRoot -Recurse -File -Include *.rs,*.dart,*.kt,*.cpp,*.h,*.ps1,*.yml,*.yaml,*.md -ErrorAction SilentlyContinue |
        Where-Object {
            $_.FullName -notmatch '[\\/](\.git|target|build|\.dart_tool|ephemeral|tests_e2e)[\\/]'
        }
)
$dlpHits = [System.Collections.Generic.List[string]]::new()
foreach ($f in $scanFiles) {
    $text = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($null -eq $text) { continue }
    $m = [regex]::Match($text, $personalPathRegex)
    if ($m.Success) {
        $rel = $f.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
        $dlpHits.Add("${rel}: $($m.Value)")
    }
}
if ($dlpHits.Count -eq 0) {
    Add-Pass "Zero hardcoded personal paths across $($scanFiles.Count) scanned files."
} else {
    Add-Failure "Hardcoded personal path(s) detected: $($dlpHits -join '; ')"
}

Write-Host "`nParity summary: $($failures.Count) failure(s), $($warnings.Count) warning(s)."
if ($failures.Count -gt 0) {
    exit 1
}
exit 0
