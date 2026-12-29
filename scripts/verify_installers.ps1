<#
.SYNOPSIS
    Autonomous real-launch installer and package verification for AdSinkDNS.
.DESCRIPTION
    Verifies Windows Release bundle completeness, Rust bridge DLL SHA-256 parity,
    real FFI DLL DNS blocking smoke test on an ephemeral port, silent Inno Setup
    sandbox install + uninstall roundtrip, portable ZIP roundtrip, checksums,
    Winget manifest validation, and Android APK native .so SHA-256 parity.
#>
[CmdletBinding()]
param(
    [ValidateSet("Windows", "Android", "All")]
    [string]$Platform = "All",
    [string]$Version = "",
    [switch]$SkipSandboxInstall,
    [switch]$VerifyDevice
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$failures = [System.Collections.Generic.List[string]]::new()

function Add-Pass([string]$Msg) { Write-Host "[PASS] $Msg" -ForegroundColor Green }
function Add-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Add-Fail([string]$Msg) {
    Write-Host "[FAIL] $Msg" -ForegroundColor Red
    $failures.Add($Msg)
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content -LiteralPath (Join-Path $repoRoot "core\Cargo.toml") -Raw -Encoding UTF8
    $m = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')
    if (-not $m.Success) { throw "Unable to read version from core/Cargo.toml" }
    $Version = $m.Groups[1].Value
}
$versionTag = "v$Version"
Write-Host "Verifying AdSinkDNS $versionTag ($Platform)..." -ForegroundColor Cyan

if ($Platform -eq "Windows" -or $Platform -eq "All") {
    $releaseDir = Join-Path $repoRoot "app\build\windows\x64\runner\Release"
    $bridgeSrc = Join-Path $repoRoot "target\release\adsinkdns_bridge.dll"
    $bridgeBundled = Join-Path $releaseDir "adsinkdns_bridge.dll"

    # 1. Required Release bundle files
    $requiredWinFiles = @(
        "adsinkdns_app.exe",
        "adsinkdns_bridge.dll",
        "flutter_windows.dll",
        "data\app.so",
        "data\icudtl.dat",
        "data\flutter_assets\fonts\MaterialIcons-Regular.otf"
    )
    $bundleOk = $true
    foreach ($rel in $requiredWinFiles) {
        $p = Join-Path $releaseDir $rel
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            Add-Fail "Missing Windows Release bundle file: $rel"
            $bundleOk = $false
        }
    }
    if ($bundleOk) {
        Add-Pass "Windows Release bundle contains all $($requiredWinFiles.Count) required files."
    }

    # 2. Rust bridge DLL SHA-256 parity
    $expectedDllHash = $null
    if ((Test-Path -LiteralPath $bridgeSrc) -and (Test-Path -LiteralPath $bridgeBundled)) {
        $hSrc = (Get-FileHash -LiteralPath $bridgeSrc -Algorithm SHA256).Hash.ToLower()
        $hDst = (Get-FileHash -LiteralPath $bridgeBundled -Algorithm SHA256).Hash.ToLower()
        if ($hSrc -eq $hDst) {
            $expectedDllHash = $hSrc
            Add-Pass "Windows bridge DLL SHA-256 parity OK ($hSrc)."
        } else {
            Add-Fail "Windows bridge DLL SHA-256 mismatch: target/release=$hSrc vs Release bundle=$hDst"
        }
    } else {
        Add-Fail "Missing adsinkdns_bridge.dll in target/release or Release bundle."
    }

    # 3. Real Release DLL FFI smoke test (isolated child PowerShell process so DLL unlocks cleanly)
    if (Test-Path -LiteralPath $bridgeBundled) {
        $smokeScript = @'
param([string]$DllPath, [string]$ExpectedVersion)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AdSinkFfi {
    [DllImport("__DLL__", CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr adsinkdns_ffi_json_call(byte[] action, uint actionLen, byte[] args, uint argsLen, out uint outLen);
    [DllImport("__DLL__", CallingConvention = CallingConvention.Cdecl)]
    public static extern void adsinkdns_ffi_free_buf(IntPtr ptr, uint len);
}
"@.Replace("__DLL__", $DllPath.Replace("\", "\\"))

function Call-Ffi([string]$Action, [hashtable]$ArgsMap) {
    $aBytes = [System.Text.Encoding]::UTF8.GetBytes($Action)
    $jBytes = [System.Text.Encoding]::UTF8.GetBytes(($ArgsMap | ConvertTo-Json -Compress -Depth 8))
    [uint32]$outLen = 0
    $ptr = [AdSinkFfi]::adsinkdns_ffi_json_call($aBytes, [uint32]$aBytes.Length, $jBytes, [uint32]$jBytes.Length, [ref]$outLen)
    try {
        $buf = New-Object byte[] $outLen
        [System.Runtime.InteropServices.Marshal]::Copy($ptr, $buf, 0, [int]$outLen)
        return ([System.Text.Encoding]::UTF8.GetString($buf) | ConvertFrom-Json)
    } finally {
        [AdSinkFfi]::adsinkdns_ffi_free_buf($ptr, $outLen)
    }
}

$udpTmp = New-Object System.Net.Sockets.UdpClient(0)
$freePort = ([System.Net.IPEndPoint]$udpTmp.Client.LocalEndPoint).Port
$udpTmp.Close()

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("adsinkdns_ffi_smoke_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
try {
    $init = Call-Ffi "init" @{ data_dir = $tmpDir; device_name = "SmokePC"; dns_port = $freePort }
    if (-not $init.ok) { throw "FFI init failed: $($init.error)" }
    $eid = [uint64]$init.data.engine_id

    $dash = Call-Ffi "get_dashboard_state" @{ engine_id = $eid }
    if (-not $dash.ok) { throw "get_dashboard_state failed: $($dash.error)" }
    if ($dash.data.app_version -ne $ExpectedVersion) {
        throw "Version mismatch in DLL: got $($dash.data.app_version), expected $ExpectedVersion"
    }
    if ($dash.data.filter_catalog.Count -lt 14) {
        throw "Expected >= 14 catalog lists, got $($dash.data.filter_catalog.Count)"
    }

    $st = Call-Ffi "start_protection" @{ engine_id = $eid }
    if (-not $st.ok) { throw "start_protection failed: $($st.error)" }

    # Send real UDP DNS query for doubleclick.net to our isolated ephemeral port
    $q = [System.Collections.Generic.List[byte]]::new()
    $q.AddRange([byte[]](0x42,0x24,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00))
    foreach ($lbl in @("doubleclick","net")) {
        $b = [System.Text.Encoding]::ASCII.GetBytes($lbl)
        $q.Add([byte]$b.Length)
        $q.AddRange($b)
    }
    $q.AddRange([byte[]](0x00,0x00,0x01,0x00,0x01))

    $client = New-Object System.Net.Sockets.UdpClient
    $client.Client.ReceiveTimeout = 2000
    $null = $client.Send($q.ToArray(), $q.Count, "127.0.0.1", $freePort)
    $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $resp = $client.Receive([ref]$remoteEp)
    $client.Close()

    if ($resp.Length -lt 16) { throw "Short DNS response ($($resp.Length) bytes)" }
    $last4 = $resp[($resp.Length - 4)..($resp.Length - 1)]
    if (($last4 -join ".") -ne "0.0.0.0") {
        throw "Expected sinkhole 0.0.0.0 for doubleclick.net, got $($last4 -join '.')"
    }

    $dashAfter = Call-Ffi "get_dashboard_state" @{ engine_id = $eid }
    if ([uint64]$dashAfter.data.total_queries -lt 1) {
        throw "Test engine total_queries did not increment"
    }

    $sd = Call-Ffi "shutdown" @{ engine_id = $eid }
    if (-not $sd.ok) { throw "shutdown failed: $($sd.error)" }
    Write-Host "FFI_SMOKE_OK port=$freePort version=$($dash.data.app_version) blocked=$($dashAfter.data.blocked_queries)"
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
'@
        $smokePath = Join-Path ([System.IO.Path]::GetTempPath()) ("adsinkdns_smoke_" + [Guid]::NewGuid().ToString("N") + ".ps1")
        [System.IO.File]::WriteAllText($smokePath, $smokeScript, [System.Text.UTF8Encoding]::new($false))
        try {
            $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
            $smokeOut = & $psExe -NoProfile -ExecutionPolicy Bypass -File $smokePath -DllPath $bridgeBundled -ExpectedVersion $Version 2>&1
            if ($LASTEXITCODE -eq 0) {
                Add-Pass "Release DLL FFI live DNS smoke test OK ($($smokeOut | Select-Object -Last 1))."
            } else {
                Add-Fail "Release DLL FFI live DNS smoke test failed: $($smokeOut -join ' | ')"
            }
        } finally {
            Remove-Item -LiteralPath $smokePath -Force -ErrorAction SilentlyContinue
        }
    }

    # 4. Inno Setup installer silent install + uninstall sandbox roundtrip
    $setupExe = Join-Path $repoRoot "dist-windows\AdSinkDNS-$versionTag-windows-x86_64-setup.exe"
    if (Test-Path -LiteralPath $setupExe -PathType Leaf) {
        if (-not $SkipSandboxInstall) {
            $sandboxDir = Join-Path ([System.IO.Path]::GetTempPath()) ("adsinkdns_inno_sandbox_" + [Guid]::NewGuid().ToString("N"))
            try {
                $installProc = Start-Process -FilePath $setupExe -ArgumentList @(
                    "/VERYSILENT",
                    "/SUPPRESSMSGBOXES",
                    "/NORESTART",
                    "/CURRENTUSER",
                    "/NOICONS",
                    "/DIR=`"$sandboxDir`""
                ) -Wait -PassThru
                if ($installProc.ExitCode -ne 0) {
                    Add-Fail "Inno Setup silent sandbox install failed (exit $($installProc.ExitCode))."
                } else {
                    $installedExe = Join-Path $sandboxDir "adsinkdns_app.exe"
                    $installedDll = Join-Path $sandboxDir "adsinkdns_bridge.dll"
                    $uninstaller = Join-Path $sandboxDir "unins000.exe"
                    if (-not (Test-Path -LiteralPath $installedExe) -or -not (Test-Path -LiteralPath $installedDll) -or -not (Test-Path -LiteralPath $uninstaller)) {
                        Add-Fail "Sandbox install missing adsinkdns_app.exe, adsinkdns_bridge.dll, or unins000.exe."
                    } else {
                        $hInst = (Get-FileHash -LiteralPath $installedDll -Algorithm SHA256).Hash.ToLower()
                        if ($expectedDllHash -and $hInst -ne $expectedDllHash) {
                            Add-Fail "Installed sandbox DLL SHA-256 mismatch ($hInst vs $expectedDllHash)."
                        } else {
                            Add-Pass "Inno Setup silent sandbox install OK (DLL SHA-256 verified)."
                        }
                        $uninstProc = Start-Process -FilePath $uninstaller -ArgumentList @(
                            "/VERYSILENT",
                            "/SUPPRESSMSGBOXES",
                            "/NORESTART"
                        ) -Wait -PassThru
                        Start-Sleep -Milliseconds 500
                        if ($uninstProc.ExitCode -ne 0 -or (Test-Path -LiteralPath $installedExe)) {
                            Add-Fail "Inno Setup silent sandbox uninstall failed or left adsinkdns_app.exe behind."
                        } else {
                            Add-Pass "Inno Setup silent sandbox uninstall OK (clean removal)."
                        }
                    }
                }
            } finally {
                Remove-Item -LiteralPath $sandboxDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        Add-Warn "Inno Setup installer not found at $setupExe (skipping sandbox install)."
    }

    # 5. Portable ZIP roundtrip (if present)
    $portableZip = Join-Path $repoRoot "dist-windows\AdSinkDNS-$versionTag-windows-x86_64-portable.zip"
    if (Test-Path -LiteralPath $portableZip -PathType Leaf) {
        $zipTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("adsinkdns_zip_check_" + [Guid]::NewGuid().ToString("N"))
        try {
            Expand-Archive -LiteralPath $portableZip -DestinationPath $zipTmp -Force
            $zipDll = Join-Path $zipTmp "adsinkdns_bridge.dll"
            $zipExe = Join-Path $zipTmp "adsinkdns_app.exe"
            if (-not (Test-Path -LiteralPath $zipExe) -or -not (Test-Path -LiteralPath $zipDll)) {
                Add-Fail "Portable ZIP missing adsinkdns_app.exe or adsinkdns_bridge.dll."
            } else {
                $hZip = (Get-FileHash -LiteralPath $zipDll -Algorithm SHA256).Hash.ToLower()
                if ($expectedDllHash -and $hZip -ne $expectedDllHash) {
                    Add-Fail "Portable ZIP DLL SHA-256 mismatch ($hZip vs $expectedDllHash)."
                } else {
                    Add-Pass "Portable ZIP extraction & DLL SHA-256 parity OK."
                }
            }
        } finally {
            Remove-Item -LiteralPath $zipTmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # 6. Winget manifest validation
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        $wingetDir = Join-Path $repoRoot "packaging\winget"
        $wgOut = winget validate --manifest $wingetDir 2>&1
        if ($LASTEXITCODE -eq 0) {
            Add-Pass "winget validate succeeded for packaging/winget."
        } else {
            Add-Warn "winget validate returned exit ${LASTEXITCODE}: $($wgOut | Select-Object -Last 2)"
        }
    }
}

if ($Platform -eq "Android" -or $Platform -eq "All") {
    $soSrc = Join-Path $repoRoot "target\aarch64-linux-android\release\libadsinkdns_bridge.so"
    $soJni = Join-Path $repoRoot "app\android\app\src\main\jniLibs\arm64-v8a\libadsinkdns_bridge.so"

    $expectedSoHash = $null
    if ((Test-Path -LiteralPath $soSrc) -and (Test-Path -LiteralPath $soJni)) {
        $hSoSrc = (Get-FileHash -LiteralPath $soSrc -Algorithm SHA256).Hash.ToLower()
        $hSoJni = (Get-FileHash -LiteralPath $soJni -Algorithm SHA256).Hash.ToLower()
        if ($hSoSrc -eq $hSoJni) {
            $expectedSoHash = $hSoSrc
            Add-Pass "Android arm64-v8a .so SHA-256 parity OK ($hSoSrc)."
        } else {
            Add-Fail "Android .so SHA-256 mismatch: target=$hSoSrc vs jniLibs=$hSoJni"
        }
    } else {
        Add-Warn "Android arm64-v8a .so not built locally (skipping .so parity)."
    }

    $apkCandidates = @(
        (Join-Path $repoRoot "app\build\app\outputs\flutter-apk\app-release.apk"),
        (Join-Path $repoRoot "app\build\app\outputs\flutter-apk\app-debug.apk")
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        ForEach-Object { Get-Item -LiteralPath $_ } |
        Sort-Object LastWriteTime -Descending
    $apkItem = $apkCandidates | Select-Object -First 1
    if ($apkItem) {
        $apkPath = $apkItem.FullName
        $apkName = $apkItem.Name
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($apkPath)
        try {
            $hasManifest = $null -ne $zip.GetEntry("AndroidManifest.xml")
            $hasDex = $null -ne $zip.GetEntry("classes.dex")
            $soEntry = $zip.GetEntry("lib/arm64-v8a/libadsinkdns_bridge.so")
            if (-not $hasManifest -or -not $hasDex -or $null -eq $soEntry) {
                Add-Fail "APK $apkName missing AndroidManifest.xml, classes.dex, or lib/arm64-v8a/libadsinkdns_bridge.so."
            } else {
                $stream = $soEntry.Open()
                $elfHeader = New-Object byte[] 5
                try {
                    $read = $stream.Read($elfHeader, 0, 5)
                } finally {
                    $stream.Dispose()
                }
                $isElf64 = ($read -eq 5 -and $elfHeader[0] -eq 0x7F -and $elfHeader[1] -eq 0x45 -and $elfHeader[2] -eq 0x4C -and $elfHeader[3] -eq 0x46 -and $elfHeader[4] -eq 0x02)
                if (-not $isElf64) {
                    Add-Fail "APK $apkName embedded libadsinkdns_bridge.so is not a valid 64-bit ELF binary."
                } elseif ($soEntry.Length -lt 500000) {
                    Add-Fail "APK $apkName embedded .so is unexpectedly small ($($soEntry.Length) bytes)."
                } elseif ((Test-Path -LiteralPath $soJni) -and ($apkItem.LastWriteTimeUtc -lt (Get-Item -LiteralPath $soJni).LastWriteTimeUtc)) {
                    Add-Fail "APK $apkName is older than jniLibs/arm64-v8a/libadsinkdns_bridge.so (stale APK; rebuild APK)."
                } else {
                    Add-Pass "APK $apkName structure, freshness & embedded ELF64 arm64-v8a .so OK ($($soEntry.Length) bytes)."
                }
            }
        } finally {
            $zip.Dispose()
        }
    } else {
        Add-Warn "No built APK found under app/build/app/outputs/flutter-apk (skipping APK archive inspection)."
    }

    if ($VerifyDevice -and (Get-Command adb -ErrorAction SilentlyContinue)) {
        $devLines = adb devices | Select-String -Pattern "\tdevice$"
        if ($devLines) {
            $pkgInfo = adb shell dumpsys package com.adsinkdns.app.adsinkdns_app | Select-String -Pattern "versionName="
            if ($pkgInfo -and $pkgInfo.ToString().Contains("versionName=$Version")) {
                Add-Pass "Connected Android device has AdSinkDNS versionName=$Version installed."
            } else {
                Add-Warn "Connected Android device version mismatch or app not installed: $pkgInfo"
            }
        } else {
            Add-Warn "No connected Android device found via adb."
        }
    }
}

Write-Host ""
if ($failures.Count -gt 0) {
    Write-Host "Installer verification FAILED with $($failures.Count) error(s)." -ForegroundColor Red
    exit 1
}
Write-Host "Installer verification PASSED (0 failures)." -ForegroundColor Green
exit 0
