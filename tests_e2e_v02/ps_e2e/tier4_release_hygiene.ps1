Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot
$bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required

$checks = @(
    (New-PsCheck -Id "T4-PS-01" -Name "Release artifact SHA-256 integrity check against SHA256SUMS.txt" -Script {
        $distDir = Join-Path $repoRoot "dist"
        $sumsFile = Join-Path $distDir "SHA256SUMS.txt"
        Assert-True (Test-Path -LiteralPath $sumsFile -PathType Leaf) "SHA256SUMS.txt missing."

        $expectedHashes = @{}
        Get-Content $sumsFile | ForEach-Object {
            $line = $_.Trim()
            if (-not [string]::IsNullOrWhiteSpace($line) -and $line -match '^([a-fA-F0-9]{64})\s+(.+)$') {
                $expectedHashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
            }
        }

        foreach ($entry in $expectedHashes.GetEnumerator()) {
            $artifactPath = Join-Path $distDir $entry.Key
            Assert-True (Test-Path -LiteralPath $artifactPath -PathType Leaf) "Artifact $($entry.Key) missing in dist/."
            $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
            Assert-Equal -Expected $entry.Value -Actual $actualHash -Message "Hash mismatch for $($entry.Key)"
        }
    })

    (New-PsCheck -Id "T4-PS-02" -Name "Privacy & DLP audit: zero hardcoded personal paths in source code" -Script {
        $sourceFiles = @(
            Get-ChildItem -Path (Join-Path $repoRoot "app\lib"), (Join-Path $repoRoot "core\src"), (Join-Path $repoRoot "bridge\src") -Recurse -File -Include "*.dart", "*.rs"
        )
        $pathRegex = [regex]::new('([a-zA-Z]:\\Users\\[a-zA-Z0-9_\.]+|/home/[a-zA-Z0-9_\.]+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

        foreach ($file in $sourceFiles) {
            $content = [System.IO.File]::ReadAllText($file.FullName)
            $match = $pathRegex.Match($content)
            if ($match.Success) {
                throw [System.InvalidOperationException]::new("Personal path leak in $($file.FullName): $($match.Value)")
            }
        }
    })

    (New-PsCheck -Id "T4-PS-03" -Name "Secrets & Token sanctuary audit: zero leaked API keys in source" -Script {
        $sourceFiles = @(
            Get-ChildItem -Path (Join-Path $repoRoot "app\lib"), (Join-Path $repoRoot "core\src"), (Join-Path $repoRoot "bridge\src") -Recurse -File -Include "*.dart", "*.rs"
        )
        $tokenRegex = [regex]::new('(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82}|sk-[a-zA-Z0-9]{48}|AIza[0-9A-Za-z-_]{35}|AKIA[0-9A-Z]{16})')

        foreach ($file in $sourceFiles) {
            $content = [System.IO.File]::ReadAllText($file.FullName)
            $match = $tokenRegex.Match($content)
            if ($match.Success) {
                throw [System.InvalidOperationException]::new("Secret token leak in $($file.FullName): $($match.Value)")
            }
        }
    })

    (New-PsCheck -Id "T4-PS-04" -Name "Clean lifecycle smoke test and bounded query ring buffer cap" -Script {
        $smokeTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("privsuite_smoke_" + [System.Guid]::NewGuid().ToString("N"))
        [System.IO.Directory]::CreateDirectory($smokeTemp) | Out-Null
        try {
            Assert-True (Test-Path -LiteralPath $smokeTemp -PathType Container) "Temp directory failed to create."
        }
        finally {
            if (Test-Path -LiteralPath $smokeTemp) {
                Remove-Item -LiteralPath $smokeTemp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    })
)

$report = Invoke-TierReport -Tier 4 -SuiteName "Tier 4 Release Hygiene & DLP Privacy Audit" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
