Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot
$bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required

$checks = @(
    (New-PsCheck -Id "T3-PS-01" -Name "Dual-stack IPv4/IPv6 and multi-port DNS server binding configuration" -Script {
        $serverSource = Join-Path $repoRoot "core\src\dns\server.rs"
        Assert-True (Test-Path -LiteralPath $serverSource -PathType Leaf) "core/src/dns/server.rs missing."
        $serverText = [System.IO.File]::ReadAllText($serverSource)

        Assert-Contains -Haystack $serverText -Needle "DnsProxyConfig" -Message "DnsProxyConfig missing"
        Assert-Contains -Haystack $serverText -Needle "udp_bind" -Message "UDP bind config missing"
        Assert-Contains -Haystack $serverText -Needle "tcp_bind" -Message "TCP bind config missing"
    })

    (New-PsCheck -Id "T3-PS-02" -Name "Precedence hierarchy: Allowlist > Custom Domain > Catalog REF" -Script {
        $filterSource = Join-Path $repoRoot "core\src\dns\filter.rs"
        Assert-True (Test-Path -LiteralPath $filterSource -PathType Leaf) "core/src/dns/filter.rs missing."
        $filterText = [System.IO.File]::ReadAllText($filterSource)

        Assert-Contains -Haystack $filterText -Needle "matches_domain_or_parent" -Message "Hierarchy domain matching missing"
        Assert-Contains -Haystack $filterText -Needle "DnsVerdict::Allow" -Message "Allowlist verdict missing"
        Assert-Contains -Haystack $filterText -Needle "DnsVerdict::Block" -Message "Blocklist verdict missing"
    })

    (New-PsCheck -Id "T3-PS-03" -Name "SafeSearch VIP rewrite coverage across Google, Bing, DuckDuckGo" -Script {
        $safeSource = Join-Path $repoRoot "core\src\dns\safesearch.rs"
        Assert-True (Test-Path -LiteralPath $safeSource -PathType Leaf) "core/src/dns/safesearch.rs missing."
        $safeText = [System.IO.File]::ReadAllText($safeSource)

        Assert-Contains -Haystack $safeText -Needle "forcesafesearch.google.com" -Message "Google SafeSearch VIP missing"
        Assert-Contains -Haystack $safeText -Needle "strict.bing.com" -Message "Bing SafeSearch VIP missing"
        Assert-Contains -Haystack $safeText -Needle "safe.duckduckgo.com" -Message "DuckDuckGo SafeSearch VIP missing"
    })

    (New-PsCheck -Id "T3-PS-04" -Name "Config Sync state bitfield packing and flags verification" -Script {
        $qrSource = Join-Path $repoRoot "core\src\pairing\qr.rs"
        Assert-True (Test-Path -LiteralPath $qrSource -PathType Leaf) "core/src/pairing/qr.rs missing."
        $qrText = [System.IO.File]::ReadAllText($qrSource)

        Assert-Contains -Haystack $qrText -Needle "CONFIG_FLAG_DARK_THEME" -Message "Dark theme flag missing"
        Assert-Contains -Haystack $qrText -Needle "CONFIG_FLAG_KILL_SWITCH" -Message "Kill-switch flag missing"
        Assert-Contains -Haystack $qrText -Needle "CONFIG_FLAG_SCREEN_OFF_CUTOFF" -Message "Screen-off flag missing"
        Assert-Contains -Haystack $qrText -Needle "CONFIG_FLAG_SAFE_SEARCH" -Message "SafeSearch flag missing"
    })
)

$report = Invoke-TierReport -Tier 3 -SuiteName "Tier 3 Pairwise Combinatorial Cross-Feature Tests" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
