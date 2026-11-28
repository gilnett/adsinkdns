[CmdletBinding()]
param(
    [switch]$ReleaseDist
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot

$checks = @(
    (New-PsCheck -Id "T4-PS-01" -Name "Release artifact SHA-256 integrity check against SHA256SUMS.txt" -Script {
        if (-not $ReleaseDist) {
            Invoke-SkipCheck "Precondition omitted: pass -ReleaseDist to verify dist/SHA256SUMS.txt."
        }

        $distDir = Join-Path $repoRoot "dist"
        $sumsFile = Join-Path $distDir "SHA256SUMS.txt"
        Assert-True (Test-Path -LiteralPath $sumsFile -PathType Leaf) "SHA256SUMS.txt missing at '$sumsFile'."

        $expectedHashes = @{}
        foreach ($rawLine in [System.IO.File]::ReadAllLines($sumsFile)) {
            $line = $rawLine.Trim()
            if (-not [string]::IsNullOrWhiteSpace($line) -and $line -match '^([a-fA-F0-9]{64})\s+[* ]?(.+)$') {
                $expectedHashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
            }
        }

        Assert-True ($expectedHashes.Count -gt 0) "SHA256SUMS.txt contains zero valid SHA-256 entries."

        foreach ($entry in $expectedHashes.GetEnumerator()) {
            $artifactPath = Join-Path $distDir $entry.Key
            Assert-True (Test-Path -LiteralPath $artifactPath -PathType Leaf) "Artifact $($entry.Key) missing in dist/."
            $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
            Assert-Equal -Expected $entry.Value -Actual $actualHash -Message "Hash mismatch for $($entry.Key)"
        }
    })

    (New-PsCheck -Id "T4-PS-02" -Name "Privacy & DLP audit: zero hardcoded personal paths in source code" -Script {
        $sourceDirs = @(
            (Join-Path $repoRoot "app\lib"),
            (Join-Path $repoRoot "app\android\app\src"),
            (Join-Path $repoRoot "core\src"),
            (Join-Path $repoRoot "core\tests"),
            (Join-Path $repoRoot "bridge\src")
        )
        foreach ($dir in $sourceDirs) {
            Assert-True (Test-Path -LiteralPath $dir -PathType Container) "Required source directory missing: $dir"
        }

        $sourceFiles = @(
            Get-ChildItem -Path $sourceDirs -Recurse -File -Include "*.dart", "*.rs", "*.kt"
        )
        Assert-True ($sourceFiles.Count -gt 0) "Expected source files across app/core/bridge."

        $pathRegex = [regex]::new('([a-zA-Z]:\\Users\\[a-zA-Z0-9_.\-]+|/home/[a-zA-Z0-9_.\-]+|/Users/[a-zA-Z0-9_.\-]+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($file in $sourceFiles) {
            $content = [System.IO.File]::ReadAllText($file.FullName)
            $match = $pathRegex.Match($content)
            if ($match.Success) {
                throw [System.InvalidOperationException]::new("Personal path leak in $($file.FullName): $($match.Value)")
            }
        }
    })

    (New-PsCheck -Id "T4-PS-03" -Name "Secrets & Token sanctuary audit: zero leaked API keys in source" -Script {
        $sourceDirs = @(
            (Join-Path $repoRoot "app\lib"),
            (Join-Path $repoRoot "app\android\app\src"),
            (Join-Path $repoRoot "core\src"),
            (Join-Path $repoRoot "core\tests"),
            (Join-Path $repoRoot "bridge\src")
        )
        foreach ($dir in $sourceDirs) {
            Assert-True (Test-Path -LiteralPath $dir -PathType Container) "Required source directory missing: $dir"
        }

        $sourceFiles = @(
            Get-ChildItem -Path $sourceDirs -Recurse -File -Include "*.dart", "*.rs", "*.kt"
        )
        Assert-True ($sourceFiles.Count -gt 0) "Expected source files across app/core/bridge."

        $tokenRegex = [regex]::new('(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82}|sk-[a-zA-Z0-9]{48}|AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z\-]{10,}|-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY-----)')
        foreach ($file in $sourceFiles) {
            $content = [System.IO.File]::ReadAllText($file.FullName)
            $match = $tokenRegex.Match($content)
            if ($match.Success) {
                throw [System.InvalidOperationException]::new("Secret token leak in $($file.FullName): $($match.Value)")
            }
        }
    })

    (New-PsCheck -Id "T4-PS-04" -Name "Live UDP ring buffer 50-entry FIFO eviction and shutdown isolation" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        $dnsPort = Get-FreeLoopbackPort
        $smokeTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("privsuite_ps_t4_" + [System.Guid]::NewGuid().ToString("N"))
        [System.IO.Directory]::CreateDirectory($smokeTemp) | Out-Null
        $engineId = $null

        try {
            $initData = Invoke-BridgeData -DllPath $bridgeDll -Action "init" -Args @{
                data_dir    = $smokeTemp
                device_name = "PS-T4-RingBuffer"
                dns_port    = $dnsPort
            }
            $engineId = [int64]$initData.engine_id

            $started = Invoke-BridgeData -DllPath $bridgeDll -Action "start_protection" -Args @{
                engine_id = $engineId
            }
            Assert-Equal "Active" ([string]$started.status) "Engine must be Active before UDP ring-buffer burst"

            for ($i = 0; $i -lt 65; $i++) {
                $suffix = $i.ToString("00")
                $domain = "q$suffix.doubleclick.net"
                $pkt = New-DnsQueryPacket -TxId ([uint16](0x4000 + $i)) -Domain $domain -QType 1
                $resp = Send-DnsUdpQuery -Port $dnsPort -Packet $pkt -TimeoutMs 1500
                Assert-True ($null -ne $resp) "Missing UDP response for $domain"
            }

            $deadline = [System.DateTime]::UtcNow.AddMilliseconds(3000)
            $state = $null
            do {
                $state = Invoke-BridgeData -DllPath $bridgeDll -Action "get_dashboard_state" -Args @{
                    engine_id = $engineId
                }
                if ([int64]$state.total_queries -ge 65) {
                    break
                }
                [System.Threading.Thread]::Sleep(25)
            } while ([System.DateTime]::UtcNow -lt $deadline)

            Assert-Equal ([int64]65) ([int64]$state.total_queries) "Expected 65 recorded live UDP queries"
            $recentLogs = @($state.recent_logs)
            Assert-Equal 50 $recentLogs.Count "recent_logs ring buffer must cap at exactly 50 entries"

            $domains = @($recentLogs | ForEach-Object { [string]$_.domain })
            Assert-Equal "q64.doubleclick.net" $domains[0] "Newest log entry must be q64.doubleclick.net"
            Assert-Equal "q15.doubleclick.net" $domains[49] "Oldest retained log entry must be q15.doubleclick.net"
            Assert-NotContains -Haystack $domains -Needle "q00.doubleclick.net" -Message "q00 must be evicted from 50-entry ring buffer"
            Assert-NotContains -Haystack $domains -Needle "q14.doubleclick.net" -Message "q14 must be evicted from 50-entry ring buffer"

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "stop_protection" -Args @{
                engine_id = $engineId
            }
            $shutdownRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "shutdown" -Args @{
                engine_id = $engineId
            }
            Assert-Equal $true ([bool]$shutdownRes.ok) "shutdown must succeed"

            $postShutdown = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "get_dashboard_state" -Args @{
                engine_id = $engineId
            }
            Assert-Equal $false ([bool]$postShutdown.ok) "get_dashboard_state after shutdown must fail"
            Assert-Equal "Network" ([string]$postShutdown.error_kind) "Post-shutdown dashboard query must return Network error"

            $probeAfterStop = Send-DnsUdpQuery -Port $dnsPort -Packet (New-DnsQueryPacket -TxId 0x4999 -Domain "doubleclick.net") -TimeoutMs 250
            Assert-True ($null -eq $probeAfterStop) "UDP DNS socket must not respond after shutdown"
            $engineId = $null
        }
        finally {
            if ($null -ne $engineId) {
                try {
                    $null = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "shutdown" -Args @{ engine_id = $engineId }
                }
                catch {}
            }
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
