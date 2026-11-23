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

    $envDll = [Environment]::GetEnvironmentVariable("PRIVSUITE_BRIDGE_DLL")
    if (-not [string]::IsNullOrWhiteSpace($envDll)) {
        $trimmedEnv = $envDll.Trim()
        if (Test-Path -LiteralPath $trimmedEnv -PathType Leaf) {
            return (Resolve-Path -LiteralPath $trimmedEnv).Path
        }
        throw [System.IO.FileNotFoundException]::new(
            "PRIVSUITE_BRIDGE_DLL points to a missing file: '$trimmedEnv'."
        )
    }

    $defaultCandidates = @(
        (Join-Path $RepoRoot "app\privsuite_bridge.dll"),
        (Join-Path $RepoRoot "target\release\privsuite_bridge.dll")
    )

    foreach ($cand in $defaultCandidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }

    if ($Required) {
        throw [System.IO.FileNotFoundException]::new(
            "Unable to locate privsuite_bridge.dll. Checked: $($defaultCandidates -join ', ')"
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
            else {
                Write-Host ("[{0}] {1} - {2}" -f $status, $check.Id, $check.Name)
            }
            $results.Add($check)
        }
    }

    $total = $passed + $failed
    Write-Host ("=== Tier {0} ({1}): Total={2}, Passed={3}, Failed={4} ===" -f $Tier, $SuiteName, $total, $passed, $failed)

    return [pscustomobject]@{
        Tier      = $Tier
        Suite     = $SuiteName
        Total     = $total
        Passed    = $passed
        Failed    = $failed
        Results   = @($results)
    }
}
