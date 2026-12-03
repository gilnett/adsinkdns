Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot

$checks = @(
    (New-PsCheck -Id "T1-PS-01" -Name "C-ABI DLL export table, NativeLibrary load, and live free_buf roundtrip" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required

        $readObj = Get-Command "llvm-readobj.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $readObj) {
            $rawExports = & $readObj.Source --coff-exports $bridgeDll 2>&1 | Out-String
            Assert-Contains -Haystack $rawExports -Needle "adsinkdns_ffi_json_call" -Message "COFF export table missing adsinkdns_ffi_json_call"
            Assert-Contains -Haystack $rawExports -Needle "adsinkdns_ffi_free_buf" -Message "COFF export table missing adsinkdns_ffi_free_buf"
        }

        $probe = Test-BridgeExports -DllPath $bridgeDll
        Assert-True $probe.HasJsonCall "NativeLibrary.TryGetExport failed for adsinkdns_ffi_json_call"
        Assert-True $probe.HasFreeBuf "NativeLibrary.TryGetExport failed for adsinkdns_ffi_free_buf"

        $res = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "__contract_probe__" -Args @{}
        Assert-Equal $false ([bool]$res.ok) "Unknown probe action must return ok=false"
        Assert-Equal "MalformedPayload" ([string]$res.error_kind) "Unknown probe action must return MalformedPayload"
    })

    (New-PsCheck -Id "T1-PS-02" -Name "Android Manifest XML DOM, VpnService declaration, and Zero-GMS check" -Script {
        $manifestPath = Join-Path $repoRoot "app\android\app\src\main\AndroidManifest.xml"
        Assert-True (Test-Path -LiteralPath $manifestPath -PathType Leaf) "AndroidManifest.xml not found."

        $manifestText = [System.IO.File]::ReadAllText($manifestPath)
        Assert-NoMatch -Text $manifestText -Pattern "com\.google\.android\.gms" -Message "GMS leak detected in manifest"
        Assert-NoMatch -Text $manifestText -Pattern "com\.google\.firebase" -Message "Firebase leak detected in manifest"

        $xml = [xml]$manifestText
        $nsMgr = [System.Xml.XmlNamespaceManager]::new($xml.NameTable)
        $nsMgr.AddNamespace("android", "http://schemas.android.com/apk/res/android")

        $vpnServiceNode = $xml.SelectSingleNode("/manifest/application/service[@android:name='com.adsinkdns.app.AdSinkDnsVpnService' or @android:name='.AdSinkDnsVpnService']", $nsMgr)
        Assert-True ($null -ne $vpnServiceNode) "Missing active AdSinkDnsVpnService declaration in AndroidManifest.xml"

        $servicePerm = $vpnServiceNode.GetAttribute("permission", "http://schemas.android.com/apk/res/android")
        Assert-Equal "android.permission.BIND_VPN_SERVICE" $servicePerm "AdSinkDnsVpnService must be guarded by android.permission.BIND_VPN_SERVICE"
    })

    (New-PsCheck -Id "T1-PS-03" -Name "Android ChannelContractTest JUnit behavioral verification" -Script {
        Invoke-AndroidJUnitTests -RepoRoot $repoRoot -TestFilter "com.adsinkdns.app.ChannelContractTest"
    })

    (New-PsCheck -Id "T1-PS-04" -Name "Cargo workspace contracts, GPL-3.0 licensing, and private crates" -Script {
        $coreCargo = Join-Path $repoRoot "core\Cargo.toml"
        $bridgeCargo = Join-Path $repoRoot "bridge\Cargo.toml"
        Assert-True (Test-Path -LiteralPath $coreCargo -PathType Leaf) "core/Cargo.toml missing."
        Assert-True (Test-Path -LiteralPath $bridgeCargo -PathType Leaf) "bridge/Cargo.toml missing."

        foreach ($tomlPath in @($coreCargo, $bridgeCargo)) {
            $lines = [System.IO.File]::ReadAllLines($tomlPath)
            $inPackage = $false
            $hasLicense = $false
            $hasPublishFalse = $false
            foreach ($rawLine in $lines) {
                $line = $rawLine.Trim()
                if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) {
                    continue
                }
                if ($line -match '^\[(.+)\]$') {
                    $inPackage = ($Matches[1].Trim() -eq "package")
                    continue
                }
                if ($inPackage) {
                    if ($line -match '^license\s*=\s*"GPL-3\.0-only"$') { $hasLicense = $true }
                    if ($line -match '^publish\s*=\s*false$') { $hasPublishFalse = $true }
                }
            }
            Assert-True $hasLicense "Missing license = 'GPL-3.0-only' in [package] of $tomlPath"
            Assert-True $hasPublishFalse "Missing publish = false in [package] of $tomlPath"
        }
    })

    (New-PsCheck -Id "T1-PS-05" -Name "C-ABI offline filter catalog REF #1 seed and block verdict" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T1-Catalog" -Script {
            param($engineId, $tempDir, $initData)

            $state = Invoke-BridgeData -DllPath $bridgeDll -Action "get_dashboard_state" -Args @{
                engine_id = $engineId
            }
            $ref1 = $state.filter_catalog | Where-Object { [int]$_.id -eq 1 } | Select-Object -First 1
            Assert-True ($null -ne $ref1) "REF #1 missing from filter_catalog"
            Assert-Equal "builtin://adsinkdns-core" ([string]$ref1.url) "REF #1 URL mismatch"
            Assert-Equal $true ([bool]$ref1.enabled) "REF #1 must be enabled by default"
            Assert-True ([int64]$ref1.rules_count -gt 0) "REF #1 rules_count must be > 0"

            $blockedRes = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
                qtype     = "A"
            }
            Assert-Equal $true ([bool]$blockedRes.blocked) "doubleclick.net must be blocked by REF #1"
            Assert-Contains -Haystack ([string]$blockedRes.rule_tag) -Needle "REF #1" -Message "Expected REF #1 rule tag"

            $allowedRes = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "example.org"
                qtype     = "A"
            }
            Assert-Equal $false ([bool]$allowedRes.blocked) "example.org must not be blocked"
        }
    })
)

$report = Invoke-TierReport -Tier 1 -SuiteName "Tier 1 Contracts & Baseline Sanity" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
