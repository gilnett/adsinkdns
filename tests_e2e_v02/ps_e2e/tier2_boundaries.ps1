Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot
$bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required

$checks = @(
    (New-PsCheck -Id "T2-PS-01" -Name "DNS server packet boundary constants (RFC 1035 DoS protection)" -Script {
        $serverSource = Join-Path $repoRoot "core\src\dns\server.rs"
        Assert-True (Test-Path -LiteralPath $serverSource -PathType Leaf) "core/src/dns/server.rs missing."
        $serverText = [System.IO.File]::ReadAllText($serverSource)

        Assert-Contains -Haystack $serverText -Needle "MAX_DNS_PACKET_LEN: usize = 4096" -Message "MAX_DNS_PACKET_LEN must be 4096"
        Assert-Contains -Haystack $serverText -Needle "MAX_QNAME_JUMPS: usize = 16" -Message "MAX_QNAME_JUMPS must be 16 to prevent pointer loop DoS"
    })

    (New-PsCheck -Id "T2-PS-02" -Name "Strict HTTPS & URL boundary validation rules in Rust core" -Script {
        $filterSource = Join-Path $repoRoot "core\src\dns\filter.rs"
        Assert-True (Test-Path -LiteralPath $filterSource -PathType Leaf) "core/src/dns/filter.rs missing."
        $filterText = [System.IO.File]::ReadAllText($filterSource)

        Assert-Contains -Haystack $filterText -Needle 'trimmed.starts_with("https://")' -Message "Strict HTTPS check missing"
        Assert-Contains -Haystack $filterText -Needle 'Custom filter URL must use https:// scheme' -Message "HTTPS error message contract violated"
    })

    (New-PsCheck -Id "T2-PS-03" -Name "OWASP Anti-Quishing & tamper-rejection rules in QR pairing" -Script {
        $qrSource = Join-Path $repoRoot "core\src\pairing\qr.rs"
        Assert-True (Test-Path -LiteralPath $qrSource -PathType Leaf) "core/src/pairing/qr.rs missing."
        $qrText = [System.IO.File]::ReadAllText($qrSource)

        Assert-Contains -Haystack $qrText -Needle "IdentityKeyPair::verify" -Message "Ed25519 signature verify requirement missing"
        Assert-Contains -Haystack $qrText -Needle "CONFIG_SYNC_VERSION" -Message "Config sync version bound missing"
    })

    (New-PsCheck -Id "T2-PS-04" -Name "SAS 6-digit rate limiting and lockout threshold" -Script {
        $sasSource = Join-Path $repoRoot "core\src\pairing\sas.rs"
        Assert-True (Test-Path -LiteralPath $sasSource -PathType Leaf) "core/src/pairing/sas.rs missing."
        $sasText = [System.IO.File]::ReadAllText($sasSource)

        Assert-Contains -Haystack $sasText -Needle "MAX_SAS_ATTEMPTS: u8 = 3" -Message "SAS rate limit must be 3 attempts"
    })
)

$report = Invoke-TierReport -Tier 2 -SuiteName "Tier 2 Boundary Value Analysis & Adversarial Gates" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
