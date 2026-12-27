Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "common.ps1")

$repoRoot = Get-RepoRoot -StartPath $PSScriptRoot

$checks = @(
    (New-PsCheck -Id "T2-PS-01" -Name "Live UDP DNS resilience against >4096B packets and QNAME pointer loops" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        $dnsPort = Get-FreeLoopbackPort

        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T2-DnsBoundary" -DnsPort $dnsPort -Script {
            param($engineId, $tempDir, $initData)

            $started = Invoke-BridgeData -DllPath $bridgeDll -Action "start_protection" -Args @{
                engine_id = $engineId
            }
            Assert-Equal "Active" ([string]$started.status) "Engine must reach Active status"

            # Send oversized (> 4096 bytes) UDP datagram
            $oversized = New-Object byte[] 4500
            $oversized[0] = 0x11
            $oversized[1] = 0x22
            $oversizedResp = Send-DnsUdpQuery -Port $dnsPort -Packet $oversized -TimeoutMs 250
            Assert-True ($null -eq $oversizedResp) "Oversized UDP packet (>4096B) must be dropped without response"

            # Send self-referencing QNAME compression pointer loop (0xC0 0x0C at offset 12)
            $loopPkt = New-DnsPointerLoopPacket -TxId 0x2233
            $loopResp = Send-DnsUdpQuery -Port $dnsPort -Packet $loopPkt -TimeoutMs 250
            Assert-True ($null -eq $loopResp) "QNAME pointer loop packet must be dropped without response"

            # Prove live DNS listener survived both adversarial packets and still sinks blocked domains
            $validQuery = New-DnsQueryPacket -TxId 0x4455 -Domain "doubleclick.net" -QType 1
            $validRespBytes = Send-DnsUdpQuery -Port $dnsPort -Packet $validQuery -TimeoutMs 1500
            Assert-True ($null -ne $validRespBytes) "Live DNS listener failed to respond after malformed packet probes"

            $info = Get-DnsResponseInfo -Packet $validRespBytes
            Assert-Equal 0x4455 $info.TxId "DNS response TxId mismatch"
            Assert-Equal $true $info.IsResponse "DNS response QR bit must be set"
            Assert-Equal 0 $info.RCode "DNS response RCode must be NOERROR (0)"
            Assert-Equal 1 $info.AnCount "Blocked domain must return 1 A record"
            Assert-Equal "0.0.0.0" $info.FirstIp "Blocked domain must sinkhole to 0.0.0.0"
        }
    })

    (New-PsCheck -Id "T2-PS-02" -Name "C-ABI strict HTTPS URL enforcement and valid HTTPS rule acceptance" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T2-Url" -Script {
            param($engineId, $tempDir, $initData)

            $badRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "add_custom_filter_or_rule" -Args @{
                engine_id = $engineId
                input     = "http://insecure-list.test/hosts.txt"
            }
            Assert-Equal $false ([bool]$badRes.ok) "Plain HTTP custom filter URL must be rejected"
            Assert-Equal "MalformedPayload" ([string]$badRes.error_kind) "Plain HTTP rejection must return MalformedPayload"
            Assert-Contains -Haystack ([string]$badRes.error) -Needle "https://" -IgnoreCase -Message "Error message must state https:// requirement"

            $goodState = Invoke-BridgeData -DllPath $bridgeDll -Action "add_custom_filter_or_rule" -Args @{
                engine_id = $engineId
                input     = "https://valid-list.test/hosts.txt"
            }
            $urls = @($goodState.custom_filter_urls | ForEach-Object { [string]$_.url })
            Assert-Contains -Haystack $urls -Needle "https://valid-list.test/hosts.txt" -Message "Valid HTTPS custom filter URL was not persisted"
        }
    })

    (New-PsCheck -Id "T2-PS-03" -Name "C-ABI Anti-Quishing rejects tampered Ed25519 qr_json and PS1 BLAKE3 MAC" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T2-Crypto" -Script {
            param($engineId, $tempDir, $initData)

            $exported = Invoke-BridgeData -DllPath $bridgeDll -Action "config_sync_export" -Args @{
                engine_id        = $engineId
                include_settings = $true
            }

            $qrObj = [string]$exported.qr_json | ConvertFrom-Json
            $qrObj.dev_name = "Tampered-Attacker"
            $tamperedQrJson = $qrObj | ConvertTo-Json -Compress -Depth 8

            $qrRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "config_sync_inspect" -Args @{
                engine_id   = $engineId
                raw_payload = $tamperedQrJson
            }
            Assert-Equal $false ([bool]$qrRes.ok) "Tampered Ed25519 qr_json must be rejected"
            Assert-Equal "Crypto" ([string]$qrRes.error_kind) "Tampered Ed25519 signature must return Crypto"

            $tamperedSyncCode = New-TamperedShortSyncCodeMac -SyncCode ([string]$exported.sync_code)
            $codeRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "config_sync_inspect" -Args @{
                engine_id = $engineId
                code      = $tamperedSyncCode
            }
            Assert-Equal $false ([bool]$codeRes.ok) "Tampered AD2/PS1 BLAKE3 MAC must be rejected"
            Assert-Equal "Crypto" ([string]$codeRes.error_kind) "Tampered AD2/PS1 MAC must return Crypto"
        }
    })

    (New-PsCheck -Id "T2-PS-04" -Name "C-ABI SAS 3-attempt verification rate-limit lockout" -Script {
        $bridgeDll = Resolve-BridgeDll -RepoRoot $repoRoot -Required
        Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T2-PeerA" -Script {
            param($engineA, $dirA, $initA)

            $qrA = Invoke-BridgeData -DllPath $bridgeDll -Action "create_qr_payload" -Args @{
                engine_id = $engineA
            }

            Invoke-WithBridgeEngine -DllPath $bridgeDll -DeviceName "PS-T2-PeerB" -Script {
                param($engineB, $dirB, $initB)

                $session = Invoke-BridgeData -DllPath $bridgeDll -Action "import_qr_payload" -Args @{
                    engine_id = $engineB
                    raw_json  = [string]$qrA.raw_json
                }
                $sessionId = [string]$session.session_id
                $validSas = [string]$session.sas_code
                $wrongSas = if ($validSas -eq "000-000") { "999-999" } else { "000-000" }

                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    $failRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "submit_manual_sas" -Args @{
                        engine_id  = $engineB
                        session_id = $sessionId
                        code       = $wrongSas
                    }
                    Assert-Equal $false ([bool]$failRes.ok) "Wrong SAS attempt #$attempt must fail"
                    Assert-Equal "AuthMismatch" ([string]$failRes.error_kind) "Wrong SAS attempt #$attempt must return AuthMismatch"
                }

                $lockedRes = Invoke-BridgeJsonCall -DllPath $bridgeDll -Action "submit_manual_sas" -Args @{
                    engine_id  = $engineB
                    session_id = $sessionId
                    code       = $validSas
                }
                Assert-Equal $false ([bool]$lockedRes.ok) "4th SAS attempt must be locked out even with valid code"
                Assert-Equal "RateLimited" ([string]$lockedRes.error_kind) "4th SAS attempt after 3 failures must return RateLimited"
            }
        }
    })

    (New-PsCheck -Id "T2-PS-05" -Name "Android DnsVpnPacketCodecTest JUnit IPv4/UDP/TCP boundary suite" -Script {
        Invoke-AndroidJUnitTests -RepoRoot $repoRoot -TestFilter "com.adsinkdns.app.DnsVpnPacketCodecTest"
    })
)

$report = Invoke-TierReport -Tier 2 -SuiteName "Tier 2 Boundary Value Analysis & Adversarial Gates" -Checks $checks
if ($report.Failed -gt 0) {
    exit 1
}
exit 0
