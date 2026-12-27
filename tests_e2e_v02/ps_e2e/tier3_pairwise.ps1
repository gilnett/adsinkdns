Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot

$checks = @(
    (New-PsCheck -Id "T3-PS-01" -Name "Live UDP and TCP loopback DNS proxy binding and stop_protection teardown" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        $dnsPort = Get-FreeLoopbackPort

        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T3-Sockets" -DnsPort $dnsPort -Script {
            param($engineId, $tempDir, $initData)

            $started = Invoke-BridgeData -DllPath $bridgeDll -Action "start_protection" -Args @{
                engine_id = $engineId
            }
            Assert-Equal "Active" ([string]$started.status) "start_protection must enter Active state"

            $udpQ = New-DnsQueryPacket -TxId 0x1001 -Domain "doubleclick.net" -QType 1
            $udpResp = Send-DnsUdpQuery -Port $dnsPort -Packet $udpQ -TimeoutMs 1500
            Assert-True ($null -ne $udpResp) "Live UDP DNS listener did not respond"
            $udpInfo = Get-DnsResponseInfo -Packet $udpResp
            Assert-Equal 0x1001 $udpInfo.TxId "UDP TxId mismatch"
            Assert-Equal $true $udpInfo.IsResponse "UDP QR bit not set"
            Assert-Equal 0 $udpInfo.RCode "UDP RCode must be 0"
            Assert-Equal "0.0.0.0" $udpInfo.FirstIp "UDP blocked sinkhole IP mismatch"

            $tcpQ = New-DnsQueryPacket -TxId 0x1002 -Domain "doubleclick.net" -QType 1
            $tcpResp = Send-DnsTcpQuery -Port $dnsPort -Packet $tcpQ -TimeoutMs 1500
            Assert-True ($null -ne $tcpResp) "Live TCP DNS listener did not respond"
            $tcpInfo = Get-DnsResponseInfo -Packet $tcpResp
            Assert-Equal 0x1002 $tcpInfo.TxId "TCP TxId mismatch"
            Assert-Equal $true $tcpInfo.IsResponse "TCP QR bit not set"
            Assert-Equal 0 $tcpInfo.RCode "TCP RCode must be 0"
            Assert-Equal "0.0.0.0" $tcpInfo.FirstIp "TCP blocked sinkhole IP mismatch"

            $stopped = Invoke-BridgeData -DllPath $bridgeDll -Action "stop_protection" -Args @{
                engine_id = $engineId
            }
            Assert-Equal "Idle" ([string]$stopped.status) "stop_protection must return Idle state"

            $afterStopResp = Send-DnsUdpQuery -Port $dnsPort -Packet $udpQ -TimeoutMs 300
            Assert-True ($null -eq $afterStopResp) "Stopped DNS listener must not reply to UDP queries"
        }
    })

    (New-PsCheck -Id "T3-PS-02" -Name "C-ABI precedence hierarchy: Allowlist > Custom Domain > Catalog REF" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T3-Precedence" -Script {
            param($engineId, $tempDir, $initData)

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "add_custom_filter_or_rule" -Args @{
                engine_id = $engineId
                input     = "custom-block.test"
            }

            $refBlocked = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
            }
            Assert-Equal $true ([bool]$refBlocked.blocked) "doubleclick.net must initially be blocked by REF #1"

            $customBlocked = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "custom-block.test"
            }
            Assert-Equal $true ([bool]$customBlocked.blocked) "custom-block.test must initially be blocked by Custom Rule"

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "add_dns_allow_rule" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "add_dns_allow_rule" -Args @{
                engine_id = $engineId
                domain    = "custom-block.test"
            }

            $refAllowed = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
            }
            Assert-Equal $false ([bool]$refAllowed.blocked) "Allowlist must override REF #1 block"

            $customAllowed = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "custom-block.test"
            }
            Assert-Equal $false ([bool]$customAllowed.blocked) "Allowlist must override Custom Rule block"

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "remove_dns_allow_rule" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "remove_dns_allow_rule" -Args @{
                engine_id = $engineId
                domain    = "custom-block.test"
            }

            $refReblocked = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "doubleclick.net"
            }
            Assert-Equal $true ([bool]$refReblocked.blocked) "Removing allow rule must restore REF #1 blocking"

            $customReblocked = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "custom-block.test"
            }
            Assert-Equal $true ([bool]$customReblocked.blocked) "Removing allow rule must restore Custom Rule blocking"
        }
    })

    (New-PsCheck -Id "T3-PS-03" -Name "Live UDP SafeSearch VIP rewrite across Google, Bing, DuckDuckGo, YouTube" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        $dnsPort = Get-FreeLoopbackPort

        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T3-SafeSearch" -DnsPort $dnsPort -Script {
            param($engineId, $tempDir, $initData)

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_safesearch_enabled" -Args @{
                engine_id = $engineId
                enabled   = $true
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_extended_safesearch_enabled" -Args @{
                engine_id = $engineId
                enabled   = $true
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "start_protection" -Args @{
                engine_id = $engineId
            }

            $expectedVips = @(
                @{ Domain = "www.google.com"; Vip = "216.239.38.120"; TxId = [uint16]0x3001 },
                @{ Domain = "www.bing.com"; Vip = "204.79.197.220"; TxId = [uint16]0x3002 },
                @{ Domain = "duckduckgo.com"; Vip = "52.142.124.215"; TxId = [uint16]0x3003 },
                @{ Domain = "www.youtube.com"; Vip = "216.239.38.119"; TxId = [uint16]0x3004 }
            )

            foreach ($row in $expectedVips) {
                $pkt = New-DnsQueryPacket -TxId $row.TxId -Domain $row.Domain -QType 1
                $resp = Send-DnsUdpQuery -Port $dnsPort -Packet $pkt -TimeoutMs 1500
                Assert-True ($null -ne $resp) "No UDP SafeSearch response for $($row.Domain)"
                $info = Get-DnsResponseInfo -Packet $resp
                Assert-Equal $true $info.IsResponse "SafeSearch response QR bit missing for $($row.Domain)"
                Assert-Equal 0 $info.RCode "SafeSearch RCode must be 0 for $($row.Domain)"
                Assert-Equal $row.Vip $info.FirstIp "SafeSearch VIP mismatch for $($row.Domain)"
            }

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_safesearch_enabled" -Args @{
                engine_id = $engineId
                enabled   = $false
            }
            $disabledRes = Invoke-BridgeData -DllPath $bridgeDll -Action "dns_lookup_test" -Args @{
                engine_id = $engineId
                domain    = "www.google.com"
                qtype     = "A"
            }
            Assert-Equal "Upstream Allowed" ([string]$disabledRes.rule_tag) "Disabling SafeSearch must stop rewriting www.google.com"
        }
    })

    (New-PsCheck -Id "T3-PS-04" -Name "C-ABI Config Sync flags bitfield packing and Replace roundtrip" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T3-SyncA" -Script {
            param($engineA, $dirA, $initA)

            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_theme_preference" -Args @{
                engine_id = $engineA
                theme     = "Dark"
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_kill_switch" -Args @{
                engine_id = $engineA
                armed     = $true
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_screen_off_cutoff" -Args @{
                engine_id = $engineA
                enabled   = $true
            }
            $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_safesearch_enabled" -Args @{
                engine_id = $engineA
                enabled   = $false
            }

            $exportA = Invoke-BridgeData -DllPath $bridgeDll -Action "config_sync_export" -Args @{
                engine_id        = $engineA
                include_settings = $true
            }

            Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T3-SyncB" -Script {
                param($engineB, $dirB, $initB)

                $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_theme_preference" -Args @{
                    engine_id = $engineB
                    theme     = "Light"
                }
                $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_kill_switch" -Args @{
                    engine_id = $engineB
                    armed     = $false
                }
                $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_screen_off_cutoff" -Args @{
                    engine_id = $engineB
                    enabled   = $false
                }
                $null = Invoke-BridgeData -DllPath $bridgeDll -Action "set_safesearch_enabled" -Args @{
                    engine_id = $engineB
                    enabled   = $true
                }

                $inspected = Invoke-BridgeData -DllPath $bridgeDll -Action "config_sync_inspect" -Args @{
                    engine_id   = $engineB
                    raw_payload = [string]$exportA.qr_json
                }
                Assert-Equal $true ([bool]$inspected.include_settings) "include_settings flag mismatch"
                Assert-Equal $true ([bool]$inspected.dark_theme) "dark_theme flag mismatch"
                Assert-Equal $true ([bool]$inspected.kill_switch) "kill_switch flag mismatch"
                Assert-Equal $true ([bool]$inspected.screen_off_cutoff) "screen_off_cutoff flag mismatch"
                Assert-Equal $false ([bool]$inspected.safe_search) "safe_search flag mismatch"

                $applied = Invoke-BridgeData -DllPath $bridgeDll -Action "config_sync_apply" -Args @{
                    engine_id   = $engineB
                    raw_payload = [string]$exportA.qr_json
                    mode        = "Replace"
                }
                Assert-Equal "Dark" ([string]$applied.theme) "Replace apply must update theme to Dark"
                Assert-Equal $true ([bool]$applied.kill_switch_armed) "Replace apply must arm kill_switch"
                Assert-Equal $true ([bool]$applied.screen_off_cutoff) "Replace apply must enable screen_off_cutoff"
                Assert-Equal $false ([bool]$applied.safesearch_enabled) "Replace apply must disable safesearch"
            }
        }
    })
)

$report = Invoke-TierReport -Tier 3 -SuiteName "Tier 3 Pairwise Combinatorial Cross-Feature Tests" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
