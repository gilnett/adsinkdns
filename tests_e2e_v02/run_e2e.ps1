[CmdletBinding()]
param(
    [ValidateSet("1", "2", "3", "4", "all")]
    [string]$Tier = "all",

    [switch]$StaticOnly,

    [switch]$ReleaseDist,

    [string]$DllPath = ""
)

if ($PSVersionTable.PSVersion.Major -lt 7) {
    [Console]::Error.WriteLine(
        "ERROR: tests_e2e_v02/run_e2e.ps1 requires PowerShell 7+ (current: $($PSVersionTable.PSVersion))."
    )
    exit 3
}

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "ps_e2e\common.ps1")

function Resolve-FlutterBat {
    $preferred = "C:\src\flutter\bin\flutter.bat"
    if (Test-Path -LiteralPath $preferred -PathType Leaf) {
        return $preferred
    }

    $cmd = Get-Command "flutter.bat" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    $cmdPlain = Get-Command "flutter" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmdPlain -and -not [string]::IsNullOrWhiteSpace($cmdPlain.Source)) {
        return $cmdPlain.Source
    }

    throw [System.IO.FileNotFoundException]::new(
        "Could not locate flutter.bat at '$preferred' or on PATH."
    )
}

function Invoke-FlutterCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FlutterBat,
        [Parameter(Mandatory = $true)][string]$WorkingDir,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )

    $prevPref = $ErrorActionPreference
    Push-Location -LiteralPath $WorkingDir
    try {
        $ErrorActionPreference = "Continue"
        & $FlutterBat @Arguments | Out-Host
        return $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevPref
        Pop-Location
    }
}

function Ensure-FlutterOfflineDeps {
    param(
        [Parameter(Mandatory = $true)][string]$FlutterBat,
        [Parameter(Mandatory = $true)][string]$FlutterDir
    )

    $pkgCfg = Join-Path $FlutterDir ".dart_tool\package_config.json"
    if (-not (Test-Path -LiteralPath $pkgCfg -PathType Leaf)) {
        Write-Host "[INFO] .dart_tool/package_config.json absent; running flutter pub get --offline..."
        $exitCode = Invoke-FlutterCommand -FlutterBat $FlutterBat -WorkingDir $FlutterDir -Arguments @("pub", "get", "--offline")
        if ($exitCode -ne 0) {
            throw [System.InvalidOperationException]::new(
                "flutter pub get --offline failed with exit code $exitCode."
            )
        }
    }
}

function Test-IsExcludedPath {
    param([Parameter(Mandatory = $true)][string]$FullPath)

    $excluded = @(
        "\.dart_tool\",
        "\build\",
        "\.pub-cache\",
        "\.git\",
        "\ephemeral\"
    )
    foreach ($seg in $excluded) {
        if ($FullPath.IndexOf($seg, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $true
        }
    }
    return $false
}

function Invoke-StaticHygieneChecks {
    param(
        [Parameter(Mandatory = $true)][string]$SuiteRoot,
        [Parameter(Mandatory = $true)][string]$FlutterDir,
        [Parameter(Mandatory = $true)][string]$FlutterBat,
        [Parameter(Mandatory = $true)][int[]]$SelectedTiers
    )

    $failures = [System.Collections.Generic.List[string]]::new()

    # 1. PowerShell AST parse across all *.ps1 under tests_e2e_v02/
    Write-Host "[CHECK 1/4] PowerShell AST parse..."
    $psFiles = @(
        Get-ChildItem -Path $SuiteRoot -Recurse -File -Filter "*.ps1" |
            Where-Object { -not (Test-IsExcludedPath -FullPath $_.FullName) } |
            Sort-Object FullName
    )
    $astErrorsCount = 0
    foreach ($psFile in $psFiles) {
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            $psFile.FullName,
            [ref]$tokens,
            [ref]$parseErrors
        )
        if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
            foreach ($err in $parseErrors) {
                $astErrorsCount++
                $msg = "$($psFile.FullName):$($err.Extent.StartLineNumber):$($err.Extent.StartColumnNumber) - $($err.Message)"
                Write-Host "[FAIL] AST: $msg"
                $failures.Add("AST parse error: $msg")
            }
        }
    }
    if ($astErrorsCount -eq 0) {
        Write-Host "[PASS] PowerShell AST parse clean across $($psFiles.Count) file(s)."
    }

    # 1b. PSScriptAnalyzer static error check (when installed)
    if ($null -ne (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
        Write-Host "[CHECK 1b/4] PSScriptAnalyzer (Severity: Error)..."
        $psaHits = @()
        foreach ($psFile in $psFiles) {
            $psaHits += @(Invoke-ScriptAnalyzer -Path $psFile.FullName -Severity Error)
        }
        if ($psaHits.Count -eq 0) {
            Write-Host "[PASS] PSScriptAnalyzer clean (0 errors) across $($psFiles.Count) file(s)."
        }
        else {
            foreach ($hit in $psaHits) {
                $msg = "$($hit.ScriptName):$($hit.Line) [$($hit.RuleName)] $($hit.Message)"
                Write-Host "[FAIL] PSScriptAnalyzer: $msg"
                $failures.Add("PSScriptAnalyzer error: $msg")
            }
        }
    }

    # 2. flutter analyze in tests_e2e_v02/flutter_e2e/
    Write-Host "[CHECK 2/4] Flutter analyze..."
    $pubspecPath = Join-Path $FlutterDir "pubspec.yaml"
    if (-not (Test-Path -LiteralPath $pubspecPath -PathType Leaf)) {
        $failures.Add("Missing $pubspecPath")
        Write-Host "[FAIL] Missing $pubspecPath"
    }
    else {
        try {
            Ensure-FlutterOfflineDeps -FlutterBat $FlutterBat -FlutterDir $FlutterDir
            $analyzeExit = Invoke-FlutterCommand -FlutterBat $FlutterBat -WorkingDir $FlutterDir -Arguments @("analyze")
            if ($analyzeExit -ne 0) {
                $failures.Add("flutter analyze exited with code $analyzeExit")
                Write-Host "[FAIL] flutter analyze exited with code $analyzeExit"
            }
            else {
                Write-Host "[PASS] flutter analyze passed with 0 issues."
            }
        }
        catch {
            $failures.Add("flutter analyze exception: $($_.Exception.Message)")
            Write-Host "[FAIL] $($_.Exception.Message)"
        }
    }

    # 3. Zero-GMS, Zero-Emoji, and English-only hygiene inside tests_e2e_v02/
    Write-Host "[CHECK 3/4] Zero-GMS, zero-emoji, and English-only hygiene..."

    # Build forbidden tokens dynamically so this script never self-matches.
    $gmsTokens = @(
        ("mobile" + "_scanner"),
        ("google" + "_mlkit"),
        ("ml" + "kit"),
        ("google" + "_fonts"),
        ("fire" + "base_"),
        ("play" + "_services"),
        ("com.google.android." + "gms"),
        ("com.google." + "mlkit"),
        ("com.google." + "firebase")
    )

    $gmsFiles = @(
        Get-ChildItem -Path $SuiteRoot -Recurse -File |
            Where-Object {
                (-not (Test-IsExcludedPath -FullPath $_.FullName)) -and
                (
                    $_.Name -eq "pubspec.yaml" -or
                    $_.Name -eq "pubspec.lock" -or
                    $_.Extension -in @(".dart", ".gradle", ".kts", ".xml")
                )
            } |
            Sort-Object FullName
    )

    $gmsHits = 0
    foreach ($gf in $gmsFiles) {
        $lines = [System.IO.File]::ReadAllLines($gf.FullName)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            $trimmed = $line.TrimStart()
            if ($gf.Name -in @("pubspec.yaml", "pubspec.lock") -and $trimmed.StartsWith("#")) {
                continue
            }
            if ($gf.Extension -eq ".dart" -and $trimmed.StartsWith("//")) {
                continue
            }
            foreach ($tok in $gmsTokens) {
                if ($line.IndexOf($tok, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $gmsHits++
                    $msg = "$($gf.FullName):$($i + 1) contains forbidden GMS token '$tok'"
                    Write-Host "[FAIL] Zero-GMS: $msg"
                    $failures.Add($msg)
                }
            }
        }
    }

    $emojiRegex = [regex]::new('[\uD83C-\uD83E][\uDC00-\uDFFF]|[\u2600-\u26FF\u2700-\u27BF\uFE0F\u231A-\u231B\u23E9-\u23FA\u2B50\u2B55]')
    $frenchDiacriticRegex = [regex]::new('[\u00C0-\u00FF\u0152\u0153\u0178]')
    $frenchTokens = @(
        ("bou" + "clier"),
        ("protec" + "tion active"),
        ("para" + "metres"),
        ("jour" + "naux"),
        ("fil" + "tres"),
        ("synchro" + "nisation"),
        ("de" + "marrer"),
        ("ar" + "reter"),
        ("[P" + "2P]")
    )

    $textFiles = @(
        Get-ChildItem -Path $SuiteRoot -Recurse -File |
            Where-Object {
                (-not (Test-IsExcludedPath -FullPath $_.FullName)) -and
                ($_.Name -ne "pubspec.lock") -and
                ($_.Extension -in @(".ps1", ".dart", ".yaml", ".md"))
            } |
            Sort-Object FullName
    )

    $emojiHits = 0
    $langHits = 0
    foreach ($tf in $textFiles) {
        $lines = [System.IO.File]::ReadAllLines($tf.FullName)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ($emojiRegex.IsMatch($line)) {
                $emojiHits++
                $msg = "$($tf.FullName):$($i + 1) contains disallowed emoji/symbol character"
                Write-Host "[FAIL] Zero-Emoji: $msg"
                $failures.Add($msg)
            }

            if ($frenchDiacriticRegex.IsMatch($line)) {
                $langHits++
                $msg = "$($tf.FullName):$($i + 1) contains non-ASCII/French diacritic character"
                Write-Host "[FAIL] English-Only: $msg"
                $failures.Add($msg)
            }

            $isNegativeAssertion = (
                $line.IndexOf("Assert-NotContains", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $line.IndexOf("Assert-NoMatch", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $line.IndexOf("findsNothing", [System.StringComparison]::Ordinal) -ge 0
            )
            if (-not $isNegativeAssertion) {
                foreach ($ft in $frenchTokens) {
                    if ($line.IndexOf($ft, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $langHits++
                        $msg = "$($tf.FullName):$($i + 1) contains disallowed non-English/legacy token '$ft'"
                        Write-Host "[FAIL] English-Only: $msg"
                        $failures.Add($msg)
                    }
                }
            }
        }
    }

    if ($gmsHits -eq 0 -and $emojiHits -eq 0 -and $langHits -eq 0) {
        Write-Host "[PASS] Hygiene checks clean (0 GMS, 0 emoji, 0 non-English hits across $($textFiles.Count) text + $($gmsFiles.Count) manifest/source files)."
    }

    # 4. Per-tier test case count summary (0 is valid prior to E2E-M2..M4)
    Write-Host "[CHECK 4/4] Per-tier test case counts..."
    $psCheckRegex = [regex]::new('New-PsCheck\b')
    $dartTestRegex = [regex]::new('(?m)^\s*(?:test|testWidgets)\s*\(')
    $grandTotal = 0

    foreach ($t in $SelectedTiers) {
        $psTierDir = Join-Path $SuiteRoot "ps_e2e"
        $psTierFiles = @(Get-ChildItem -Path $psTierDir -File -Filter "tier${t}_*.ps1" -ErrorAction SilentlyContinue)
        $psCount = 0
        foreach ($psf in $psTierFiles) {
            $raw = [System.IO.File]::ReadAllText($psf.FullName)
            $psCount += $psCheckRegex.Matches($raw).Count
        }

        $dartTierDir = Join-Path $FlutterDir "test\tier$t"
        $dartCount = 0
        if (Test-Path -LiteralPath $dartTierDir -PathType Container) {
            $dartTierFiles = @(Get-ChildItem -Path $dartTierDir -Recurse -File -Filter "*_test.dart")
            foreach ($df in $dartTierFiles) {
                $raw = [System.IO.File]::ReadAllText($df.FullName)
                $dartCount += $dartTestRegex.Matches($raw).Count
            }
        }

        $tierTotal = $psCount + $dartCount
        $grandTotal += $tierTotal
        Write-Host ("[INFO] Tier {0}: ps_e2e={1}, flutter_e2e={2}, total={3}" -f $t, $psCount, $dartCount, $tierTotal)
    }
    Write-Host "[INFO] Total discovered test cases across selected tiers: $grandTotal"

    return @($failures)
}

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot
$flutterE2EDir = Join-Path $PSScriptRoot "flutter_e2e"
$psE2EDir = Join-Path $PSScriptRoot "ps_e2e"
$flutterBat = Resolve-FlutterBat
$selectedTiers = if ($Tier -eq "all") { @(1, 2, 3, 4) } else { @([int]$Tier) }
$prevBridgeDll = [Environment]::GetEnvironmentVariable("ADSINKDNS_BRIDGE_DLL")

try {
    if (-not [string]::IsNullOrWhiteSpace($DllPath)) {
        $resolvedDll = Resolve-BridgeDll -DllPath $DllPath -RepoRoot $repoRoot -Required
        $env:ADSINKDNS_BRIDGE_DLL = $resolvedDll
        Write-Host "[INFO] ADSINKDNS_BRIDGE_DLL=$resolvedDll"
    }
    else {
        $resolvedDll = Resolve-BridgeDll -RepoRoot $repoRoot
        if ($null -ne $resolvedDll) {
            $env:ADSINKDNS_BRIDGE_DLL = $resolvedDll
            Write-Host "[INFO] Auto-discovered ADSINKDNS_BRIDGE_DLL=$resolvedDll"
        }
        elseif ($StaticOnly) {
            Write-Host "[INFO] adsinkdns_bridge.dll not found (ok in -StaticOnly mode)."
        }
        else {
            Write-Host "[WARN] adsinkdns_bridge.dll not found; FFI tests requiring live DLL will fail if invoked."
        }
    }

    if ($StaticOnly) {
        $staticFailures = @(
            Invoke-StaticHygieneChecks `
                -SuiteRoot $PSScriptRoot `
                -FlutterDir $flutterE2EDir `
                -FlutterBat $flutterBat `
                -SelectedTiers $selectedTiers
        )
        if ($staticFailures.Count -gt 0) {
            Write-Host "=== StaticOnly Result: FAILED ($($staticFailures.Count) issue(s)) ==="
            exit 1
        }
        Write-Host "=== StaticOnly Result: PASSED ==="
        exit 0
    }

    $pwshExe = (Get-Process -Id $PID).Path
    $overallFailed = $false

    foreach ($t in $selectedTiers) {
        Write-Host "=== Running Tier $t ==="

        $psScripts = @(
            Get-ChildItem -Path $psE2EDir -File -Filter "tier${t}_*.ps1" -ErrorAction SilentlyContinue |
                Sort-Object Name
        )
        if ($psScripts.Count -eq 0) {
            Write-Host "[SKIP] No ps_e2e/tier${t}_*.ps1 scripts found."
        }
        else {
            foreach ($script in $psScripts) {
                Write-Host "[RUN] $($script.Name)"
                $scriptArgs = @()
                if ($script.Name -eq "tier4_release_hygiene.ps1" -and $ReleaseDist) {
                    $scriptArgs += "-ReleaseDist"
                }
                $prevPref = $ErrorActionPreference
                try {
                    $ErrorActionPreference = "Continue"
                    & $pwshExe -NoProfile -ExecutionPolicy Bypass -File $script.FullName @scriptArgs
                    $psExit = $LASTEXITCODE
                }
                finally {
                    $ErrorActionPreference = $prevPref
                }
                if ($psExit -ne 0) {
                    Write-Host "[FAIL] $($script.Name) exited with code $psExit"
                    $overallFailed = $true
                }
            }
        }

        $dartTierDir = Join-Path $flutterE2EDir "test\tier$t"
        $dartTestFiles = @()
        if (Test-Path -LiteralPath $dartTierDir -PathType Container) {
            $dartTestFiles = @(Get-ChildItem -Path $dartTierDir -Recurse -File -Filter "*_test.dart")
        }

        if ($dartTestFiles.Count -eq 0) {
            Write-Host "[SKIP] No Dart tests in flutter_e2e/test/tier$t."
        }
        else {
            Ensure-FlutterOfflineDeps -FlutterBat $flutterBat -FlutterDir $flutterE2EDir
            Write-Host "[RUN] flutter test test/tier$t ($($dartTestFiles.Count) file(s))"
            $dartExit = Invoke-FlutterCommand -FlutterBat $flutterBat -WorkingDir $flutterE2EDir -Arguments @("test", "test/tier$t")
            if ($dartExit -ne 0) {
                Write-Host "[FAIL] flutter test test/tier$t exited with code $dartExit"
                $overallFailed = $true
            }
        }
    }

    if ($overallFailed) {
        Write-Host "=== E2E Execution Result: FAILED ==="
        exit 1
    }

    Write-Host "=== E2E Execution Result: PASSED ==="
    exit 0
}
finally {
    if ($null -eq $prevBridgeDll) {
        Remove-Item Env:ADSINKDNS_BRIDGE_DLL -ErrorAction SilentlyContinue
    }
    else {
        $env:ADSINKDNS_BRIDGE_DLL = $prevBridgeDll
    }
}
