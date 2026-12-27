Set-StrictMode -Version Latest

function Get-RepoRoot {
    [CmdletBinding()]
    param(
        [string]$StartPath = $PSScriptRoot
    )

    if ([string]::IsNullOrWhiteSpace($StartPath)) {
        $StartPath = (Get-Location).Path
    }

    $resolved = Resolve-Path -LiteralPath $StartPath -ErrorAction Stop
    $dir = [System.IO.DirectoryInfo]::new($resolved.Path)

    while ($null -ne $dir) {
        $cargoToml = Join-Path $dir.FullName "Cargo.toml"
        $appPubspec = Join-Path $dir.FullName "app\pubspec.yaml"
        if ((Test-Path -LiteralPath $cargoToml -PathType Leaf) -and
            (Test-Path -LiteralPath $appPubspec -PathType Leaf)) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }

    throw [System.IO.DirectoryNotFoundException]::new(
        "Could not locate repository root containing Cargo.toml and app\pubspec.yaml starting from '$StartPath'."
    )
}

function Resolve-BridgeDll {
    [CmdletBinding()]
    param(
        [string]$DllPath = "",
        [string]$RepoRoot = "",
        [switch]$Required
    )

    if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
        $RepoRoot = Get-RepoRoot -StartPath $PSScriptRoot
    }

    if (-not [string]::IsNullOrWhiteSpace($DllPath)) {
        $candidate = $DllPath.Trim()
        if (-not [System.IO.Path]::IsPathRooted($candidate)) {
            $cwdCandidate = Join-Path (Get-Location).Path $candidate
            if (Test-Path -LiteralPath $cwdCandidate -PathType Leaf) {
                return (Resolve-Path -LiteralPath $cwdCandidate).Path
            }
            $repoCandidate = Join-Path $RepoRoot $candidate
            if (Test-Path -LiteralPath $repoCandidate -PathType Leaf) {
                return (Resolve-Path -LiteralPath $repoCandidate).Path
            }
        }
        elseif (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }

        throw [System.IO.FileNotFoundException]::new(
            "Explicit -DllPath does not exist: '$DllPath'."
        )
    }

    $envDll = [Environment]::GetEnvironmentVariable("ADSINKDNS_BRIDGE_DLL")
    if (-not [string]::IsNullOrWhiteSpace($envDll)) {
        $trimmedEnv = $envDll.Trim()
        if (Test-Path -LiteralPath $trimmedEnv -PathType Leaf) {
            return (Resolve-Path -LiteralPath $trimmedEnv).Path
        }
        throw [System.IO.FileNotFoundException]::new(
            "ADSINKDNS_BRIDGE_DLL points to a missing file: '$trimmedEnv'."
        )
    }

    $releaseCand = Join-Path $RepoRoot "target\release\adsinkdns_bridge.dll"
    $appCand = Join-Path $RepoRoot "app\adsinkdns_bridge.dll"
    if ((Test-Path -LiteralPath $releaseCand -PathType Leaf) -and (Test-Path -LiteralPath $appCand -PathType Leaf)) {
        $relHash = (Get-FileHash -LiteralPath $releaseCand -Algorithm SHA256).Hash
        $appHash = (Get-FileHash -LiteralPath $appCand -Algorithm SHA256).Hash
        if ($relHash -ne $appHash) {
            Write-Warning "adsinkdns_bridge.dll SHA-256 mismatch between target\release and app\; using target\release."
        }
    }

    $defaultCandidates = @(
        $releaseCand,
        $appCand,
        (Join-Path $RepoRoot "target\debug\adsinkdns_bridge.dll")
    )

    foreach ($cand in $defaultCandidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }

    if ($Required) {
        throw [System.IO.FileNotFoundException]::new(
            "Unable to locate adsinkdns_bridge.dll. Checked: $($defaultCandidates -join ', ')"
        )
    }

    return $null
}

function Assert-True {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [object]$Condition,

        [Parameter(Position = 1)]
        [string]$Message = "Expected condition to be true."
    )

    if (-not [bool]$Condition) {
        throw [System.InvalidOperationException]::new("Assert-True failed: $Message")
    }
}

function Test-ValuesEqual {
    param(
        [AllowNull()][object]$Left,
        [AllowNull()][object]$Right,
        [bool]$IgnoreCase
    )

    if ($null -eq $Left -and $null -eq $Right) {
        return $true
    }
    if ($null -eq $Left -or $null -eq $Right) {
        return $false
    }

    if (($Left -is [string]) -and ($Right -is [string])) {
        $cmp = if ($IgnoreCase) {
            [System.StringComparison]::OrdinalIgnoreCase
        }
        else {
            [System.StringComparison]::Ordinal
        }
        return [string]::Equals($Left, $Right, $cmp)
    }

    if (($Left -is [string]) -ne ($Right -is [string])) {
        return $false
    }

    if (($Left -is [System.Collections.IList]) -and ($Right -is [System.Collections.IList])) {
        if ($Left.Count -ne $Right.Count) {
            return $false
        }
        for ($i = 0; $i -lt $Left.Count; $i++) {
            if (-not (Test-ValuesEqual -Left $Left[$i] -Right $Right[$i] -IgnoreCase $IgnoreCase)) {
                return $false
            }
        }
        return $true
    }

    return ($Left -ceq $Right)
}

function Format-ValuePreview {
    param(
        [AllowNull()][object]$Value
    )

    if ($null -eq $Value) {
        return "<null>"
    }
    if ($Value -is [System.Collections.IList]) {
        $items = @()
        foreach ($el in $Value) {
            $items += (Format-ValuePreview -Value $el)
        }
        return "[" + ($items -join ", ") + "]"
    }
    $text = [string]$Value
    if ($text.Length -gt 200) {
        return $text.Substring(0, 200) + "...(truncated)"
    }
    return "'$text'"
}

function Assert-Equal {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [object]$Expected,

        [Parameter(Position = 1)]
        [AllowNull()]
        [object]$Actual,

        [Parameter(Position = 2)]
        [string]$Message = "",

        [switch]$IgnoreCase
    )

    if (-not (Test-ValuesEqual -Left $Expected -Right $Actual -IgnoreCase ([bool]$IgnoreCase))) {
        $expStr = Format-ValuePreview -Value $Expected
        $actStr = Format-ValuePreview -Value $Actual
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-Equal failed: expected $expStr, got $actStr.$suffix"
        )
    }
}

function Test-HaystackContains {
    param(
        [AllowNull()][object]$Haystack,
        [string]$Needle,
        [bool]$IgnoreCase
    )

    $cmp = if ($IgnoreCase) {
        [System.StringComparison]::OrdinalIgnoreCase
    }
    else {
        [System.StringComparison]::Ordinal
    }

    if ($Haystack -is [string]) {
        return $Haystack.IndexOf($Needle, $cmp) -ge 0
    }

    if ($Haystack -is [System.Collections.IEnumerable]) {
        foreach ($item in $Haystack) {
            if ($null -ne $item -and [string]::Equals([string]$item, $Needle, $cmp)) {
                return $true
            }
        }
        return $false
    }

    return ([string]$Haystack).IndexOf($Needle, $cmp) -ge 0
}

function Assert-Contains {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$Haystack,

        [Parameter(Mandatory = $true, Position = 1)]
        [AllowEmptyString()]
        [string]$Needle,

        [Parameter(Position = 2)]
        [string]$Message = "",

        [switch]$IgnoreCase
    )

    if ($null -eq $Haystack) {
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-Contains failed: Haystack is null while searching for '$Needle'.$suffix"
        )
    }

    if (-not (Test-HaystackContains -Haystack $Haystack -Needle $Needle -IgnoreCase ([bool]$IgnoreCase))) {
        $preview = Format-ValuePreview -Value $Haystack
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-Contains failed: '$Needle' not found in $preview.$suffix"
        )
    }
}

function Assert-NotContains {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$Haystack,

        [Parameter(Mandatory = $true, Position = 1)]
        [AllowEmptyString()]
        [string]$Needle,

        [Parameter(Position = 2)]
        [string]$Message = "",

        [switch]$IgnoreCase
    )

    if ($null -eq $Haystack) {
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-NotContains failed: Haystack is null while checking absence of '$Needle'.$suffix"
        )
    }

    if (Test-HaystackContains -Haystack $Haystack -Needle $Needle -IgnoreCase ([bool]$IgnoreCase)) {
        $preview = Format-ValuePreview -Value $Haystack
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-NotContains failed: unexpected '$Needle' found in $preview.$suffix"
        )
    }
}

function Assert-NoMatch {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$Pattern,

        [Parameter(Position = 2)]
        [string]$Message = "",

        [switch]$CaseSensitive
    )

    if ($null -eq $Text) {
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-NoMatch failed: Text is null while checking pattern '$Pattern'.$suffix"
        )
    }

    $opts = [System.Text.RegularExpressions.RegexOptions]::Multiline
    if (-not $CaseSensitive) {
        $opts = $opts -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    }

    $match = [regex]::Match($Text, $Pattern, $opts)
    if ($match.Success) {
        $prefix = $Text.Substring(0, $match.Index)
        $lineNum = ($prefix.Split("`n")).Count
        $snippet = $match.Value
        if ($snippet.Length -gt 120) {
            $snippet = $snippet.Substring(0, 120) + "..."
        }
        $suffix = if ([string]::IsNullOrWhiteSpace($Message)) { "" } else { " $Message" }
        throw [System.InvalidOperationException]::new(
            "Assert-NoMatch failed at line $lineNum matching '$Pattern' (hit: '$snippet').$suffix"
        )
    }
}

function New-PsCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Script
    )

    return [pscustomobject]@{
        Id     = $Id
        Name   = $Name
        Script = $Script
    }
}

if (-not ("AdSinkDNS.E2E.SkipCheckException" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
namespace AdSinkDNS.E2E {
    public sealed class SkipCheckException : Exception {
        public SkipCheckException(string message) : base(message) {}
    }
}
"@
}

function Invoke-SkipCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Reason
    )

    throw [AdSinkDNS.E2E.SkipCheckException]::new($Reason)
}

function Invoke-TierReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 4)]
        [int]$Tier,

        [Parameter(Mandatory = $true)]
        [string]$SuiteName,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Checks
    )

    $results = [System.Collections.Generic.List[object]]::new()
    $passed = 0
    $failed = 0
    $skipped = 0

    foreach ($check in $Checks) {
        $hasScript = ($null -ne $check.PSObject.Properties["Script"]) -and ($null -ne $check.Script)
        if ($hasScript) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                & $check.Script
                $sw.Stop()
                $ms = [int]$sw.ElapsedMilliseconds
                $passed++
                Write-Host ("[PASS] {0} - {1} ({2} ms)" -f $check.Id, $check.Name, $ms)
                $results.Add([pscustomobject]@{
                    Id         = $check.Id
                    Name       = $check.Name
                    Status     = "PASS"
                    DurationMs = $ms
                    Error      = ""
                })
            }
            catch [AdSinkDNS.E2E.SkipCheckException] {
                $sw.Stop()
                $ms = [int]$sw.ElapsedMilliseconds
                $skipReason = $_.Exception.Message
                $skipped++
                Write-Host ("[SKIP] {0} - {1}: {2}" -f $check.Id, $check.Name, $skipReason)
                $results.Add([pscustomobject]@{
                    Id         = $check.Id
                    Name       = $check.Name
                    Status     = "SKIP"
                    DurationMs = $ms
                    Error      = $skipReason
                })
            }
            catch {
                $sw.Stop()
                $ms = [int]$sw.ElapsedMilliseconds
                $errMsg = $_.Exception.Message
                $failed++
                Write-Host ("[FAIL] {0} - {1}: {2}" -f $check.Id, $check.Name, $errMsg)
                $results.Add([pscustomobject]@{
                    Id         = $check.Id
                    Name       = $check.Name
                    Status     = "FAIL"
                    DurationMs = $ms
                    Error      = $errMsg
                })
            }
        }
        else {
            $status = [string]$check.Status
            if ($status -eq "PASS") {
                $passed++
                Write-Host ("[PASS] {0} - {1}" -f $check.Id, $check.Name)
            }
            elseif ($status -eq "FAIL") {
                $failed++
                Write-Host ("[FAIL] {0} - {1}: {2}" -f $check.Id, $check.Name, $check.Error)
            }
            elseif ($status -eq "SKIP") {
                $skipped++
                Write-Host ("[SKIP] {0} - {1}: {2}" -f $check.Id, $check.Name, $check.Error)
            }
            else {
                Write-Host ("[{0}] {1} - {2}" -f $status, $check.Id, $check.Name)
            }
            $results.Add($check)
        }
    }

    $total = $passed + $failed + $skipped
    Write-Host ("=== Tier {0} ({1}): Total={2}, Passed={3}, Failed={4}, Skipped={5} ===" -f $Tier, $SuiteName, $total, $passed, $failed, $skipped)

    return [pscustomobject]@{
        Tier      = $Tier
        Suite     = $SuiteName
        Total     = $total
        Passed    = $passed
        Failed    = $failed
        Skipped   = $skipped
        Results   = @($results)
    }
}


if (-not ("AdSinkDNS.E2E.NativeBridge" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace AdSinkDNS.E2E {
    public sealed class BridgeExportProbe {
        public bool HasJsonCall { get; set; }
        public bool HasFreeBuf { get; set; }
    }

    public static class NativeBridge {
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr FfiJsonCallDelegate(
            IntPtr actionPtr,
            uint actionLen,
            IntPtr argsPtr,
            uint argsLen,
            out uint outLen
        );

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void FfiFreeBufDelegate(IntPtr ptr, uint len);

        private sealed class LoadedBridge {
            public IntPtr Handle;
            public FfiJsonCallDelegate JsonCall;
            public FfiFreeBufDelegate FreeBuf;
        }

        private static readonly object SyncRoot = new object();
        private static readonly Dictionary<string, LoadedBridge> Cache =
            new Dictionary<string, LoadedBridge>(StringComparer.OrdinalIgnoreCase);

        private static LoadedBridge GetOrLoad(string dllPath) {
            string fullPath = Path.GetFullPath(dllPath);
            lock (SyncRoot) {
                LoadedBridge existing;
                if (Cache.TryGetValue(fullPath, out existing)) {
                    return existing;
                }
                IntPtr handle = NativeLibrary.Load(fullPath);
                IntPtr callPtr;
                IntPtr freePtr;
                if (!NativeLibrary.TryGetExport(handle, "adsinkdns_ffi_json_call", out callPtr)) {
                    NativeLibrary.Free(handle);
                    throw new EntryPointNotFoundException("Missing export: adsinkdns_ffi_json_call");
                }
                if (!NativeLibrary.TryGetExport(handle, "adsinkdns_ffi_free_buf", out freePtr)) {
                    NativeLibrary.Free(handle);
                    throw new EntryPointNotFoundException("Missing export: adsinkdns_ffi_free_buf");
                }
                var loaded = new LoadedBridge {
                    Handle = handle,
                    JsonCall = Marshal.GetDelegateForFunctionPointer<FfiJsonCallDelegate>(callPtr),
                    FreeBuf = Marshal.GetDelegateForFunctionPointer<FfiFreeBufDelegate>(freePtr)
                };
                Cache[fullPath] = loaded;
                return loaded;
            }
        }

        public static BridgeExportProbe TestExports(string dllPath) {
            string fullPath = Path.GetFullPath(dllPath);
            IntPtr handle = NativeLibrary.Load(fullPath);
            try {
                IntPtr p1;
                IntPtr p2;
                bool hasCall = NativeLibrary.TryGetExport(handle, "adsinkdns_ffi_json_call", out p1) && p1 != IntPtr.Zero;
                bool hasFree = NativeLibrary.TryGetExport(handle, "adsinkdns_ffi_free_buf", out p2) && p2 != IntPtr.Zero;
                return new BridgeExportProbe {
                    HasJsonCall = hasCall,
                    HasFreeBuf = hasFree
                };
            }
            finally {
                NativeLibrary.Free(handle);
            }
        }

        public static string CallJson(string dllPath, string action, string argsJson) {
            LoadedBridge bridge = GetOrLoad(dllPath);
            byte[] actionBytes = Encoding.UTF8.GetBytes(action ?? string.Empty);
            byte[] argsBytes = Encoding.UTF8.GetBytes(argsJson ?? "{}");

            IntPtr actionPtr = Marshal.AllocHGlobal(Math.Max(1, actionBytes.Length));
            IntPtr argsPtr = Marshal.AllocHGlobal(Math.Max(1, argsBytes.Length));
            IntPtr resPtr = IntPtr.Zero;
            uint outLen = 0;

            try {
                if (actionBytes.Length > 0) {
                    Marshal.Copy(actionBytes, 0, actionPtr, actionBytes.Length);
                }
                if (argsBytes.Length > 0) {
                    Marshal.Copy(argsBytes, 0, argsPtr, argsBytes.Length);
                }

                resPtr = bridge.JsonCall(
                    actionPtr,
                    (uint)actionBytes.Length,
                    argsPtr,
                    (uint)argsBytes.Length,
                    out outLen
                );

                if (resPtr == IntPtr.Zero) {
                    throw new InvalidOperationException("adsinkdns_ffi_json_call returned null pointer for action '" + action + "'.");
                }
                if (outLen == 0) {
                    throw new InvalidOperationException("adsinkdns_ffi_json_call returned zero-length buffer for action '" + action + "'.");
                }

                byte[] outBytes = new byte[checked((int)outLen)];
                Marshal.Copy(resPtr, outBytes, 0, outBytes.Length);
                return Encoding.UTF8.GetString(outBytes);
            }
            finally {
                if (resPtr != IntPtr.Zero && outLen > 0) {
                    bridge.FreeBuf(resPtr, outLen);
                }
                Marshal.FreeHGlobal(argsPtr);
                Marshal.FreeHGlobal(actionPtr);
            }
        }
    }
}
"@
}

function Test-BridgeExports {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath
    )

    return [AdSinkDNS.E2E.NativeBridge]::TestExports($DllPath)
}

function Invoke-BridgeJsonCall {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath,

        [Parameter(Mandatory = $true)]
        [string]$Action,

        [hashtable]$Args = @{}
    )

    $argsJson = if ($null -eq $Args -or $Args.Count -eq 0) {
        "{}"
    }
    else {
        ConvertTo-Json -InputObject $Args -Compress -Depth 12
    }

    $rawJson = [AdSinkDNS.E2E.NativeBridge]::CallJson($DllPath, $Action, $argsJson)
    return ($rawJson | ConvertFrom-Json -Depth 16)
}

function Invoke-BridgeData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath,

        [Parameter(Mandatory = $true)]
        [string]$Action,

        [hashtable]$Args = @{}
    )

    $res = Invoke-BridgeJsonCall -DllPath $DllPath -Action $Action -Args $Args
    if (-not $res.ok) {
        throw [System.InvalidOperationException]::new(
            "FFI action '$Action' failed ($($res.error_kind)): $($res.error)"
        )
    }
    return $res.data
}

function Invoke-WithBridgeEngine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath,

        [string]$DeviceName = "AdSinkDNS-PS-E2E",

        [int]$DnsPort = 0,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Script
    )

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("adsinkdns_ps_e2e_" + [System.Guid]::NewGuid().ToString("N"))
    [System.IO.Directory]::CreateDirectory($tempDir) | Out-Null
    $engineId = $null
    $innerFailed = $false

    try {
        $initData = Invoke-BridgeData -DllPath $DllPath -Action "init" -Args @{
            data_dir    = $tempDir
            device_name = $DeviceName
            dns_port    = $DnsPort
        }
        $engineId = [int64]$initData.engine_id
        & $Script $engineId $tempDir $initData
    }
    catch {
        $innerFailed = $true
        throw
    }
    finally {
        try {
            if ($null -ne $engineId) {
                $shutdownRes = Invoke-BridgeJsonCall -DllPath $DllPath -Action "shutdown" -Args @{
                    engine_id = $engineId
                }
                if (-not $innerFailed -and (-not $shutdownRes.ok)) {
                    throw [System.InvalidOperationException]::new(
                        "Engine shutdown failed for engine_id=${engineId}: $($shutdownRes.error)"
                    )
                }
            }
        }
        finally {
            if (Test-Path -LiteralPath $tempDir) {
                Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function New-TamperedShortSyncCodeMac {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SyncCode
    )

    $prefix = $null
    if ($SyncCode.StartsWith("AD2:", [System.StringComparison]::Ordinal)) {
        $prefix = "AD2:"
    }
    elseif ($SyncCode.StartsWith("PS1:", [System.StringComparison]::Ordinal)) {
        $prefix = "PS1:"
    }
    else {
        throw [System.ArgumentException]::new("Expected AD2: or PS1: prefix.", "SyncCode")
    }

    $b64 = $SyncCode.Substring($prefix.Length).Replace("-", "+").Replace("_", "/")
    $mod = $b64.Length % 4
    if ($mod -eq 2) { $b64 += "==" }
    elseif ($mod -eq 3) { $b64 += "=" }
    elseif ($mod -eq 1) {
        throw [System.FormatException]::new("Invalid base64url length in $prefix sync code.")
    }

    $bytes = [System.Convert]::FromBase64String($b64)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0x01
    $reEncoded = [System.Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    return "$prefix$reEncoded"
}

function Get-FreeLoopbackPort {
    [CmdletBinding()]
    param()

    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $port = 0
        try {
            $tcp.Start()
            $port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
        }
        finally {
            $tcp.Stop()
        }

        $udp = $null
        try {
            $udp = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $port))
            return $port
        }
        catch {
            continue
        }
        finally {
            if ($null -ne $udp) {
                $udp.Dispose()
            }
        }
    }

    throw [System.InvalidOperationException]::new("Unable to allocate a free UDP+TCP loopback port.")
}

function New-DnsQueryPacket {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [uint16]$TxId,

        [Parameter(Mandatory = $true)]
        [string]$Domain,

        [uint16]$QType = 1
    )

    $ms = [System.IO.MemoryStream]::new()
    try {
        # Header: TxId, Flags (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        $ms.WriteByte([byte](($TxId -shr 8) -band 0xFF))
        $ms.WriteByte([byte]($TxId -band 0xFF))
        $ms.WriteByte(0x01)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x01)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x00)

        $cleanDomain = $Domain.Trim().TrimEnd(".")
        if (-not [string]::IsNullOrEmpty($cleanDomain)) {
            foreach ($label in $cleanDomain.Split(".")) {
                $labelBytes = [System.Text.Encoding]::ASCII.GetBytes($label)
                $ms.WriteByte([byte]$labelBytes.Length)
                $ms.Write($labelBytes, 0, $labelBytes.Length)
            }
        }
        $ms.WriteByte(0x00)

        $ms.WriteByte([byte](($QType -shr 8) -band 0xFF))
        $ms.WriteByte([byte]($QType -band 0xFF))
        $ms.WriteByte(0x00)
        $ms.WriteByte(0x01)

        return $ms.ToArray()
    }
    finally {
        $ms.Dispose()
    }
}

function New-DnsPointerLoopPacket {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [uint16]$TxId
    )

    return [byte[]]@(
        [byte](($TxId -shr 8) -band 0xFF), [byte]($TxId -band 0xFF),
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0xC0, 0x0C,
        0x00, 0x01,
        0x00, 0x01
    )
}

function Send-DnsUdpQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Port,

        [Parameter(Mandatory = $true)]
        [byte[]]$Packet,

        [int]$TimeoutMs = 1500
    )

    $udp = [System.Net.Sockets.UdpClient]::new()
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Client.SendTimeout = $TimeoutMs
        $endpoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $Port)
        $null = $udp.Send($Packet, $Packet.Length, $endpoint)
        $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        return $udp.Receive([ref]$remote)
    }
    catch [System.Net.Sockets.SocketException] {
        return $null
    }
    finally {
        $udp.Dispose()
    }
}

function Send-DnsTcpQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Port,

        [Parameter(Mandatory = $true)]
        [byte[]]$Packet,

        [int]$TimeoutMs = 1500
    )

    $tcp = [System.Net.Sockets.TcpClient]::new()
    try {
        $tcp.ReceiveTimeout = $TimeoutMs
        $tcp.SendTimeout = $TimeoutMs
        $connectTask = $tcp.ConnectAsync([System.Net.IPAddress]::Loopback, $Port)
        if (-not $connectTask.Wait($TimeoutMs)) {
            return $null
        }
        $stream = $tcp.GetStream()
        $lenPrefix = [byte[]]@(
            [byte](($Packet.Length -shr 8) -band 0xFF),
            [byte]($Packet.Length -band 0xFF)
        )
        $stream.Write($lenPrefix, 0, 2)
        $stream.Write($Packet, 0, $Packet.Length)
        $stream.Flush()

        $hdr = New-Object byte[] 2
        $readHdr = 0
        while ($readHdr -lt 2) {
            $n = $stream.Read($hdr, $readHdr, 2 - $readHdr)
            if ($n -le 0) {
                return $null
            }
            $readHdr += $n
        }
        $respLen = ([int]$hdr[0] -shl 8) -bor [int]$hdr[1]
        if ($respLen -le 0) {
            return $null
        }
        $resp = New-Object byte[] $respLen
        $readBody = 0
        while ($readBody -lt $respLen) {
            $n = $stream.Read($resp, $readBody, $respLen - $readBody)
            if ($n -le 0) {
                return $null
            }
            $readBody += $n
        }
        return $resp
    }
    catch {
        return $null
    }
    finally {
        $tcp.Dispose()
    }
}

function Skip-DnsWireName {
    param(
        [Parameter(Mandatory = $true)][byte[]]$Packet,
        [Parameter(Mandatory = $true)][int]$Offset
    )

    $pos = $Offset
    $jumps = 0
    while ($pos -lt $Packet.Length) {
        $len = [int]$Packet[$pos]
        if (($len -band 0xC0) -eq 0xC0) {
            if ($pos + 1 -ge $Packet.Length) {
                throw [System.FormatException]::new("Truncated DNS compression pointer.")
            }
            return ($pos + 2)
        }
        if ($len -eq 0) {
            return ($pos + 1)
        }
        $pos += 1 + $len
        $jumps++
        if ($jumps -gt 64) {
            throw [System.FormatException]::new("Malformed DNS QNAME label chain.")
        }
    }
    throw [System.FormatException]::new("Unterminated DNS wire name.")
}

function Get-DnsResponseInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Packet
    )

    if ($Packet.Length -lt 12) {
        throw [System.FormatException]::new("DNS response packet shorter than 12 bytes: $($Packet.Length)")
    }

    $txId = ([int]$Packet[0] -shl 8) -bor [int]$Packet[1]
    $flags = ([int]$Packet[2] -shl 8) -bor [int]$Packet[3]
    $isResponse = (($flags -band 0x8000) -ne 0)
    $rCode = ($flags -band 0x000F)
    $qdCount = ([int]$Packet[4] -shl 8) -bor [int]$Packet[5]
    $anCount = ([int]$Packet[6] -shl 8) -bor [int]$Packet[7]

    $firstIp = ""
    $offset = 12
    for ($q = 0; $q -lt $qdCount; $q++) {
        $offset = Skip-DnsWireName -Packet $Packet -Offset $offset
        $offset += 4
    }

    if ($anCount -gt 0 -and $offset -lt $Packet.Length) {
        $offset = Skip-DnsWireName -Packet $Packet -Offset $offset
        if ($offset + 10 -le $Packet.Length) {
            $rrType = ([int]$Packet[$offset] -shl 8) -bor [int]$Packet[$offset + 1]
            $rdLength = ([int]$Packet[$offset + 8] -shl 8) -bor [int]$Packet[$offset + 9]
            $rdataStart = $offset + 10
            if ($rrType -eq 1 -and $rdLength -eq 4 -and ($rdataStart + 4) -le $Packet.Length) {
                $firstIp = "{0}.{1}.{2}.{3}" -f $Packet[$rdataStart], $Packet[$rdataStart + 1], $Packet[$rdataStart + 2], $Packet[$rdataStart + 3]
            }
        }
    }

    return [pscustomobject]@{
        TxId       = $txId
        IsResponse = $isResponse
        RCode      = $rCode
        QdCount    = $qdCount
        AnCount    = $anCount
        FirstIp    = $firstIp
    }
}

function Invoke-AndroidJUnitTests {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [string]$TestFilter
    )

    $androidDir = Join-Path $RepoRoot "app\android"
    if (-not (Test-Path -LiteralPath $androidDir -PathType Container)) {
        throw [System.IO.DirectoryNotFoundException]::new("Android project directory missing: $androidDir")
    }

    $gradleExe = $null
    $gradlewPath = Join-Path $androidDir "gradlew.bat"
    if (Test-Path -LiteralPath $gradlewPath -PathType Leaf) {
        $gradleExe = $gradlewPath
    }
    else {
        $userHome = [Environment]::GetFolderPath("UserProfile")
        $wrapperDists = Join-Path $userHome ".gradle\wrapper\dists"
        if (Test-Path -LiteralPath $wrapperDists -PathType Container) {
            $foundGradle = Get-ChildItem -Path $wrapperDists -Recurse -File -Filter "gradle.bat" -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*gradle-9.5.0*" } |
                Select-Object -First 1
            if ($null -eq $foundGradle) {
                $foundGradle = Get-ChildItem -Path $wrapperDists -Recurse -File -Filter "gradle.bat" -ErrorAction SilentlyContinue |
                    Select-Object -First 1
            }
            if ($null -ne $foundGradle) {
                $gradleExe = $foundGradle.FullName
            }
        }
        if ($null -eq $gradleExe) {
            $cmd = Get-Command "gradle.bat" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $cmd) {
                $gradleExe = $cmd.Source
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($gradleExe)) {
        throw [System.IO.FileNotFoundException]::new("Unable to locate gradlew.bat or cached Gradle distribution.")
    }

    $prevJavaHome = $env:JAVA_HOME
    if ([string]::IsNullOrWhiteSpace($env:JAVA_HOME)) {
        $userHome = [Environment]::GetFolderPath("UserProfile")
        $jdksDir = Join-Path $userHome ".jdks"
        if (Test-Path -LiteralPath $jdksDir -PathType Container) {
            $jdkCand = Get-ChildItem -Path $jdksDir -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                Select-Object -First 1
            if ($null -ne $jdkCand -and (Test-Path -LiteralPath (Join-Path $jdkCand.FullName "bin\java.exe") -PathType Leaf)) {
                $env:JAVA_HOME = $jdkCand.FullName
            }
        }
    }

    $localPropsPath = Join-Path $androidDir "local.properties"
    $createdLocalProps = $false
    if (-not (Test-Path -LiteralPath $localPropsPath -PathType Leaf)) {
        $flutterRoot = $null
        if (Test-Path -LiteralPath "C:\src\flutter\bin\flutter.bat" -PathType Leaf) {
            $flutterRoot = "C:\src\flutter"
        }
        else {
            $flutterCmd = Get-Command "flutter.bat" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $flutterCmd) {
                $flutterRoot = Split-Path (Split-Path $flutterCmd.Source -Parent) -Parent
            }
        }

        $androidSdk = $env:ANDROID_HOME
        if ([string]::IsNullOrWhiteSpace($androidSdk)) {
            $androidSdk = $env:ANDROID_SDK_ROOT
        }
        if ([string]::IsNullOrWhiteSpace($androidSdk)) {
            $localAppData = [Environment]::GetFolderPath("LocalApplicationData")
            $androidSdk = Join-Path $localAppData "Android\Sdk"
        }

        if ([string]::IsNullOrWhiteSpace($flutterRoot) -or -not (Test-Path -LiteralPath $androidSdk -PathType Container)) {
            throw [System.InvalidOperationException]::new("Cannot synthesize app/android/local.properties (flutterRoot='$flutterRoot', androidSdk='$androidSdk').")
        }

        $propsLines = @(
            "sdk.dir=$($androidSdk.Replace('\', '/'))"
            "flutter.sdk=$($flutterRoot.Replace('\', '/'))"
        )
        [System.IO.File]::WriteAllLines($localPropsPath, $propsLines)
        $createdLocalProps = $true
    }

    $prevPref = $ErrorActionPreference
    Push-Location -LiteralPath $androidDir
    try {
        $ErrorActionPreference = "Continue"
        $output = & $gradleExe ":app:testDebugUnitTest" "--tests" $TestFilter "--no-daemon" "--offline" 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            $output = & $gradleExe ":app:testDebugUnitTest" "--tests" $TestFilter "--no-daemon" 2>&1 | Out-String
        }
        if ($LASTEXITCODE -ne 0) {
            throw [System.InvalidOperationException]::new("Gradle testDebugUnitTest ($TestFilter) failed (exit $LASTEXITCODE):`n$output")
        }
    }
    finally {
        $ErrorActionPreference = $prevPref
        Pop-Location
        if ($createdLocalProps -and (Test-Path -LiteralPath $localPropsPath -PathType Leaf)) {
            Remove-Item -LiteralPath $localPropsPath -Force -ErrorAction SilentlyContinue
        }
        if ([string]::IsNullOrWhiteSpace($prevJavaHome)) {
            Remove-Item Env:JAVA_HOME -ErrorAction SilentlyContinue
        }
        else {
            $env:JAVA_HOME = $prevJavaHome
        }
    }
}
