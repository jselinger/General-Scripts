<#
_Josh Selinger with AI
_V1.0

.SYNOPSIS
    Compares two FortiGate configuration files and writes a context-aware diff.

.DESCRIPTION
    Parses both .conf files into a config / edit hierarchy and compares them.
    Every change is printed inside the commands needed to reach it, e.g.:

        config vpn ipsec phase1-interface
            edit "XYZ-HQ"
        -       set dpd-retrycount 3
        +       set dpd-retrycount 5
            next
        end

    - Changes to encrypted values (set ... ENC <blob>, -----BEGIN ... keys) are ignored.
    - Comment lines (#config-version, #conf_file_ver, ...) are ignored.
    - Re-ordering of entries is ignored. Only content differences are reported.
    - Added/removed encrypted values are shown masked as <encrypted>.

    Two files are written (the CLI script omits 'set uuid' lines and the
    'config firewall internet-service-name' section; the report keeps them):
      1. A readable diff report  (+ added, - removed, unmarked = context)
      2. A paste-ready CLI change script that takes the reference config to the
         difference config (set / unset / delete). Skip with -NoCli.

.PARAMETER ReferencePath   The "before" config file.
.PARAMETER DifferencePath  The "after" config file.
.PARAMETER OutputPath      Diff report path. Default: FortiDiff_<timestamp>.diff.txt in the current folder.
.PARAMETER CliOutputPath   CLI script path.  Default: FortiDiff_<timestamp>.cli.txt in the current folder.
.PARAMETER NoCli           Do not create the CLI change script.

.EXAMPLE
    .\Compare-FortiConfig.ps1 -ReferencePath .\pre.conf -DifferencePath .\post.conf
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReferencePath,
    [Parameter(Mandatory)][string]$DifferencePath,
    [string]$OutputPath,
    [string]$CliOutputPath,
    [switch]$NoCli
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Strip surrounding quotes (e.g. when a path is pasted at the parameter prompt)
$ReferencePath  = $ReferencePath.Trim().Trim('"').Trim("'")
$DifferencePath = $DifferencePath.Trim().Trim('"').Trim("'")
if ($OutputPath)    { $OutputPath    = $OutputPath.Trim().Trim('"').Trim("'") }
if ($CliOutputPath) { $CliOutputPath = $CliOutputPath.Trim().Trim('"').Trim("'") }

$script:EncPattern = '(?s)^(set|append)\s+\S+\s+(ENC\s|"?-----BEGIN)'
# Sections whose changes are left out of the CLI change script (the diff report still shows them)
$script:CliIgnoreSections = @(
    'config firewall internet-service-name'
)
$script:Stats = @{ Added = 0; Removed = 0; Changed = 0; EncryptedIgnored = 0 }

# ---------------------------------------------------------------- helpers
function Test-Encrypted([string]$Line) {
    return [regex]::IsMatch($Line, $script:EncPattern)
}

function Hide-Encrypted([string]$Line) {
    if (Test-Encrypted $Line) {
        return [regex]::Replace($Line, '(?s)^((?:set|append)\s+\S+\s+).*$', '${1}<encrypted>')
    }
    return $Line
}

function Get-QuoteCount([string]$Text) {
    return [regex]::Matches($Text, '(?<!\\)"').Count
}

function Get-Closer([string]$Header) {
    if ($Header -like 'edit *') { return 'next' }
    return 'end'
}

function New-Node([string]$Header, [string]$Kind) {
    [pscustomobject]@{
        Header   = $Header
        Kind     = $Kind
        Settings = New-Object System.Collections.Specialized.OrderedDictionary
        Children = New-Object System.Collections.Specialized.OrderedDictionary
    }
}

function Get-KeyUnion($A, $B) {
    $r = New-Object System.Collections.Generic.List[string]
    foreach ($k in $A.Keys) { $r.Add([string]$k) }
    foreach ($k in $B.Keys) { if (-not $A.Contains($k)) { $r.Add([string]$k) } }
    return , $r
}

# ---------------------------------------------------------------- parser
function Read-FgtConfig([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "File not found: $Path" }
    $raw = [System.IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Path).Path)

    # Join values that span several lines (multi-line quoted strings / certificates)
    $logical = New-Object System.Collections.Generic.List[string]
    $buf = $null
    foreach ($l in $raw) {
        if ($null -ne $buf) {
            $buf = $buf + "`n" + $l.TrimEnd("`r")
            if (((Get-QuoteCount $buf) % 2) -eq 0) { $logical.Add($buf); $buf = $null }
            continue
        }
        $t = $l.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        if (((Get-QuoteCount $t) % 2) -eq 1) { $buf = $t; continue }
        $logical.Add($t)
    }
    if ($null -ne $buf) { $logical.Add($buf) }

    $root  = New-Node 'root' 'root'
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push($root)

    foreach ($t in $logical) {
        if ($t -match '^(config|edit)\s+') {
            $kind   = $Matches[1]
            $parent = $stack.Peek()
            if (-not $parent.Children.Contains($t)) {
                $parent.Children.Add($t, (New-Node $t $kind))
            }
            $stack.Push($parent.Children[$t])
            continue
        }
        if ($t -eq 'next' -or $t -eq 'end') {
            if ($stack.Count -gt 1) { [void]$stack.Pop() }
            continue
        }
        if ($t -match '^(set|unset|append|select|unselect)\s+(\S+)') {
            $stack.Peek().Settings[$Matches[2]] = $t
        }
    }
    return $root
}

# ---------------------------------------------------------------- report diff
# Depth = indentation level of the node's contents (its settings and child headers).
function Get-Block($Node, [int]$Depth, [string]$Mark) {
    $ind = '    ' * $Depth
    "$Mark $ind$($Node.Header)"
    foreach ($v in $Node.Settings.Values) { "$Mark $ind    $(Hide-Encrypted $v)" }
    foreach ($c in $Node.Children.Values) { Get-Block $c ($Depth + 1) $Mark }
    "$Mark $ind$(Get-Closer $Node.Header)"
}

function Get-ReportDiff($Old, $New, [int]$Depth) {
    $ind = '    ' * $Depth

    foreach ($k in (Get-KeyUnion $Old.Settings $New.Settings)) {
        $a = $null; $b = $null
        if ($Old.Settings.Contains($k)) { $a = [string]$Old.Settings[$k] }
        if ($New.Settings.Contains($k)) { $b = [string]$New.Settings[$k] }

        if ($null -ne $a -and $null -ne $b) {
            if ($a -ceq $b) { continue }
            if ((Test-Encrypted $a) -and (Test-Encrypted $b)) { $script:Stats.EncryptedIgnored++; continue }
            "-   $ind$(Hide-Encrypted $a)"
            "+   $ind$(Hide-Encrypted $b)"
            $script:Stats.Changed++
        }
        elseif ($null -ne $a) { "-   $ind$(Hide-Encrypted $a)"; $script:Stats.Removed++ }
        else                  { "+   $ind$(Hide-Encrypted $b)"; $script:Stats.Added++ }
    }

    foreach ($h in (Get-KeyUnion $Old.Children $New.Children)) {
        $hasO = $Old.Children.Contains($h)
        $hasN = $New.Children.Contains($h)
        if ($hasO -and $hasN) {
            $sub = @(Get-ReportDiff $Old.Children[$h] $New.Children[$h] ($Depth + 1))
            if ($sub.Count -gt 0) {
                "  $ind$h"
                $sub
                "  $ind$(Get-Closer $h)"
            }
        }
        elseif ($hasO) { Get-Block $Old.Children[$h] $Depth '-'; $script:Stats.Removed++ }
        else           { Get-Block $New.Children[$h] $Depth '+'; $script:Stats.Added++ }
    }
}

# ---------------------------------------------------------------- CLI change script
function Get-CliBlock($Node, [int]$Depth) {
    $ind = '    ' * $Depth
    "$ind$($Node.Header)"
    foreach ($k in $Node.Settings.Keys) {
        if ($k -eq 'uuid') { continue }   # uuid is not carried into the CLI script
        "$ind    $($Node.Settings[$k])"
    }
    foreach ($c in $Node.Children.Values) { Get-CliBlock $c ($Depth + 1) }
    "$ind$(Get-Closer $Node.Header)"
}

function Get-CliDiff($Old, $New, [int]$Depth) {
    $ind = '    ' * $Depth

    foreach ($k in (Get-KeyUnion $Old.Settings $New.Settings)) {
        if ($k -eq 'uuid') { continue }   # uuid is not carried into the CLI script
        $a = $null; $b = $null
        if ($Old.Settings.Contains($k)) { $a = [string]$Old.Settings[$k] }
        if ($New.Settings.Contains($k)) { $b = [string]$New.Settings[$k] }

        if ($null -ne $a -and $null -ne $b) {
            if ($a -ceq $b) { continue }
            if ((Test-Encrypted $a) -and (Test-Encrypted $b)) { continue }
            "$ind$b"
        }
        elseif ($null -ne $a) { if ($a -notmatch '^unset\s') { "${ind}unset $k" } }
        else                  { "$ind$b" }
    }

    foreach ($h in (Get-KeyUnion $Old.Children $New.Children)) {
        if ($script:CliIgnoreSections -contains $h) { continue }   # section ignored in CLI script
        $hasO = $Old.Children.Contains($h)
        $hasN = $New.Children.Contains($h)
        if ($hasO -and $hasN) {
            $sub = @(Get-CliDiff $Old.Children[$h] $New.Children[$h] ($Depth + 1))
            if ($sub.Count -gt 0) {
                "$ind$h"
                $sub
                "$ind$(Get-Closer $h)"
            }
        }
        elseif ($hasO) {
            if ($h -like 'edit *') { "${ind}delete $($h.Substring(5))" }
            else { "$ind$h"; "$ind    purge"; "${ind}end" }
        }
        else { Get-CliBlock $New.Children[$h] $Depth }
    }
}

# ---------------------------------------------------------------- main
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$here  = (Get-Location).Path
if (-not $OutputPath)    { $OutputPath    = Join-Path $here "FortiDiff_$stamp.diff.txt" }
if (-not $CliOutputPath) { $CliOutputPath = Join-Path $here "FortiDiff_$stamp.cli.txt" }

Write-Host "Parsing reference : $ReferencePath"
$old = Read-FgtConfig $ReferencePath
Write-Host "Parsing difference: $DifferencePath"
$new = Read-FgtConfig $DifferencePath

$body = @(Get-ReportDiff $old $new 0)

$header = @(
    '# FortiGate configuration diff'
    "# Reference : $ReferencePath"
    "# Difference: $DifferencePath"
    "# Generated : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    "# Added: $($script:Stats.Added)  Removed: $($script:Stats.Removed)  Changed: $($script:Stats.Changed)  (encrypted-value changes ignored: $($script:Stats.EncryptedIgnored))"
    '# Legend: "+" added in difference, "-" only in reference, unmarked = context needed to enter the section'
    ''
)
if ($body.Count -eq 0) { $body = @('# No differences found (ignoring encrypted values and comments).') }
[System.IO.File]::WriteAllLines($OutputPath, [string[]]($header + $body))
Write-Host "Diff report written to: $OutputPath" -ForegroundColor Green

if (-not $NoCli) {
    $cli = @(Get-CliDiff $old $new 0)
    $cliHeader = @(
        '# FortiGate CLI change script: reference -> difference'
        '# Review before pasting. Encrypted value, uuid and internet-service-name changes are NOT included.'
        ''
    )
    [System.IO.File]::WriteAllLines($CliOutputPath, [string[]]($cliHeader + $cli))
    Write-Host "CLI change script written to: $CliOutputPath" -ForegroundColor Green
}

Write-Host ("Added: {0}  Removed: {1}  Changed: {2}  Encrypted ignored: {3}" -f `
    $script:Stats.Added, $script:Stats.Removed, $script:Stats.Changed, $script:Stats.EncryptedIgnored)
