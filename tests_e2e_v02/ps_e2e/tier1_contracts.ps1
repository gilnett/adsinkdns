Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot
$bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required

$checks = @(
    (New-PsCheck -Id "T1-PS-01" -Name "C-ABI DLL export contract check" -Script {
        $readObj = Get-Command "llvm-readobj.exe" -ErrorAction SilentlyContinue
        if ($null -ne $readObj) {
            $rawExports = & $readObj.Source --coff-exports $bridgeDll 2>&1 | Out-String
            Assert-Contains -Haystack $rawExports -Needle "privsuite_ffi_json_call" -Message "Missing export privsuite_ffi_json_call"
            Assert-Contains -Haystack $rawExports -Needle "privsuite_ffi_free_buf" -Message "Missing export privsuite_ffi_free_buf"
        }
        else {
            $bytes = [System.IO.File]::ReadAllBytes($bridgeDll)
            $text = [System.Text.Encoding]::ASCII.GetString($bytes)
            Assert-Contains -Haystack $text -Needle "privsuite_ffi_json_call" -Message "Missing export symbol in binary"
            Assert-Contains -Haystack $text -Needle "privsuite_ffi_free_buf" -Message "Missing export symbol in binary"
        }
    })

    (New-PsCheck -Id "T1-PS-02" -Name "Android Manifest and VpnService contract" -Script {
        $manifestPath = Join-Path $repoRoot "app\android\app\src\main\AndroidManifest.xml"
        Assert-True (Test-Path -LiteralPath $manifestPath -PathType Leaf) "AndroidManifest.xml not found."
        $manifestText = [System.IO.File]::ReadAllText($manifestPath)
        Assert-Contains -Haystack $manifestText -Needle "android.permission.BIND_VPN_SERVICE" -Message "BIND_VPN_SERVICE missing"
        Assert-Contains -Haystack $manifestText -Needle "com.privsuite.app.PrivSuiteVpnService" -Message "PrivSuiteVpnService declaration missing"
        Assert-NoMatch -Text $manifestText -Pattern "com\.google\.android\.gms" -Message "GMS leak detected in manifest"
        Assert-NoMatch -Text $manifestText -Pattern "com\.google\.firebase" -Message "Firebase leak detected in manifest"
    })

    (New-PsCheck -Id "T1-PS-03" -Name "Native Android JNI packet codec and VpnService source validity" -Script {
        $vpnServicePath = Join-Path $repoRoot "app\android\app\src\main\kotlin\com\privsuite\app\PrivSuiteVpnService.kt"
        $codecPath = Join-Path $repoRoot "app\android\app\src\main\kotlin\com\privsuite\app\DnsVpnPacketCodec.kt"
        Assert-True (Test-Path -LiteralPath $vpnServicePath -PathType Leaf) "PrivSuiteVpnService.kt not found."
        Assert-True (Test-Path -LiteralPath $codecPath -PathType Leaf) "DnsVpnPacketCodec.kt not found."
        
        $vpnText = [System.IO.File]::ReadAllText($vpnServicePath)
        Assert-Contains -Haystack $vpnText -Needle "10.215.173.1" -Message "Virtual TUN IP missing"
        Assert-Contains -Haystack $vpnText -Needle "10.215.173.2" -Message "Virtual DNS IP missing"
        Assert-Contains -Haystack $vpnText -Needle "15353" -Message "Local Rust DNS proxy port missing"
    })

    (New-PsCheck -Id "T1-PS-04" -Name "Cargo workspace contracts, GPL-3.0 licensing, and private crates" -Script {
        $coreCargo = Join-Path $repoRoot "core\Cargo.toml"
        $bridgeCargo = Join-Path $repoRoot "bridge\Cargo.toml"
        Assert-True (Test-Path -LiteralPath $coreCargo -PathType Leaf) "core/Cargo.toml missing."
        Assert-True (Test-Path -LiteralPath $bridgeCargo -PathType Leaf) "bridge/Cargo.toml missing."

        $coreText = [System.IO.File]::ReadAllText($coreCargo)
        $bridgeText = [System.IO.File]::ReadAllText($bridgeCargo)

        Assert-Contains -Haystack $coreText -Needle 'license = "GPL-3.0-only"' -Message "Core license contract violated"
        Assert-Contains -Haystack $coreText -Needle 'publish = false' -Message "Core publish contract violated"
        Assert-Contains -Haystack $bridgeText -Needle 'license = "GPL-3.0-only"' -Message "Bridge license contract violated"
        Assert-Contains -Haystack $bridgeText -Needle 'publish = false' -Message "Bridge publish contract violated"
    })

    (New-PsCheck -Id "T1-PS-05" -Name "Filter catalog offline seed contract (REF #1 Core Ads)" -Script {
        $filterSource = Join-Path $repoRoot "core\src\dns\filter.rs"
        Assert-True (Test-Path -LiteralPath $filterSource -PathType Leaf) "core/src/dns/filter.rs missing."
        $filterText = [System.IO.File]::ReadAllText($filterSource)

        Assert-Contains -Haystack $filterText -Needle "builtin://privsuite-core" -Message "REF #1 offline seed URL missing"
        Assert-Contains -Haystack $filterText -Needle "doubleclick.net" -Message "Essential tracker seed missing"
        Assert-Contains -Haystack $filterText -Needle "google-analytics.com" -Message "Analytics tracker seed missing"
    })
)

$report = Invoke-TierReport -Tier 1 -SuiteName "Tier 1 Contracts & Baseline Sanity" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
