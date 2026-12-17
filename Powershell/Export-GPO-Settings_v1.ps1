#Requires -Modules GroupPolicy
<#
.SYNOPSIS
  Exports ALL settings from ALL GPOs in a domain (read-only).
  Produces: per-GPO XML + HTML reports, a master CSV of every setting,
  a settings-by-category CSV, and an HTML index/report.
  Works interactively or as SYSTEM (scheduled task, RMM, psexec -s).
.DESCRIPTION
  Settings are extracted generically from each GPO's XML report: every
  leaf element under Computer/Configuration and User/Configuration is
  emitted as a row (GPO, scope, extension, setting path, value), so
  nothing is missed regardless of the CSE type.
.EXAMPLE
  .\Export-GPO-Settings.ps1
.EXAMPLE
  .\Export-GPO-Settings.ps1 -Domain corp.contoso.com -OutputPath C:\Audit -SkipPerGpoReports
#>
[CmdletBinding()]
param(
    [string]$Domain,                # optional override; auto-detected if blank
    [string]$Server,                # optional DC override
    [string]$OutputPath,            # optional; default differs for SYSTEM vs interactive
    [switch]$SkipPerGpoReports,     # skip writing individual XML/HTML per GPO (faster)
    [switch]$IncludeGpoLinks         # include link info in the master CSV
)

$ErrorActionPreference = 'Stop'

#region ---------- RUN CONTEXT / DOMAIN / DC (reused logic) ----------
$identity    = [Security.Principal.WindowsIdentity]::GetCurrent()
$RunAs       = $identity.Name
$IsSystem    = $identity.IsSystem
$Interactive = [Environment]::UserInteractive -and -not $IsSystem

function Get-AuditDomain {
    $candidates = [ordered]@{}
    if ($env:USERDNSDOMAIN) { $candidates['USERDNSDOMAIN'] = $env:USERDNSDOMAIN }
    try { $candidates['GetComputerDomain'] = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().Name } catch {}
    try {
        $cs = Get-CimInstance Win32_ComputerSystem
        if ($cs.PartOfDomain) { $candidates['Win32_ComputerSystem'] = $cs.Domain }
    } catch {}
    foreach ($p in @(
        @{K='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; V='Domain'},
        @{K='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; V='DhcpDomain'},
        @{K='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine'; V='Distinguished-Name'}
    )) {
        try {
            $v = (Get-ItemProperty -Path $p.K -Name $p.V -ErrorAction Stop).($p.V)
            if ($v) {
                if ($p.V -eq 'Distinguished-Name') {
                    $v = (($v -split ',' | Where-Object { $_ -like 'DC=*' }) -replace '^DC=','') -join '.'
                }
                if ($v) { $candidates["Registry:$($p.V)"] = $v }
            }
        } catch {}
    }
    try {
        $d = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
        if ($d) { $candidates['IPGlobalProperties'] = $d }
    } catch {}
    foreach ($k in $candidates.Keys) {
        $val = $candidates[$k]
        if ($val -and $val -notmatch '^(WORKGROUP|localdomain)$' -and $val -match '\.') {
            Write-Verbose "Domain detected via $k : $val"
            return [pscustomobject]@{ Name = $val.ToLower(); Source = $k }
        }
    }
    return $null
}

function Get-AuditDC([string]$Dom) {
    if (Get-Command Get-ADDomainController -ErrorAction SilentlyContinue) {
        try { return (Get-ADDomainController -DomainName $Dom -Discover -ErrorAction Stop).HostName | Select-Object -First 1 } catch {}
    }
    try {
        $ctx = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $Dom)
        return [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx).FindDomainController().Name
    } catch {}
    try {
        $o = nltest "/dsgetdc:$Dom" 2>$null | Select-String 'DC:\s+\\\\(\S+)'
        if ($o) { return $o.Matches[0].Groups[1].Value }
    } catch {}
    return $Dom
}

$DomainSource = 'Parameter'
if (-not $Domain) {
    $found = Get-AuditDomain
    if (-not $found) { throw "Could not determine the AD domain. Is this machine domain-joined? Re-run with -Domain contoso.local" }
    $Domain = $found.Name; $DomainSource = $found.Source
}
if (-not $Server) { $Server = Get-AuditDC $Domain }
$dc = $Server

if (-not $OutputPath) {
    $stamp = Get-Date -Format yyyyMMdd_HHmm
    $base  = if ($IsSystem) { Join-Path $env:ProgramData 'GPO-Settings-Export' }
             else           { Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'GPO-Settings-Export' }
    $OutputPath = Join-Path $base $stamp
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$reportsDir = Join-Path $OutputPath 'Reports'
if (-not $SkipPerGpoReports) { New-Item -ItemType Directory -Path $reportsDir -Force | Out-Null }

Import-Module GroupPolicy
Write-Host "Run as: $RunAs | Domain: $Domain (via $DomainSource) | DC: $dc | Output: $OutputPath" -ForegroundColor Cyan
#endregion

#region ---------- HELPERS ----------
# Friendly names for common CSE GUIDs found in GPO XML reports
$cseNames = @{
    '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' = 'Registry (Administrative Templates)'
    '{B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A}' = 'EFS Recovery'
    '{8BE14FA9-3348-44A3-B2F9-C57F68280C05}' = 'Scripts'
    '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}' = 'Security Settings'
    '{B587E2B1-EE35-4571-A35E-6A1F6A82D2AE}' = 'Internet Explorer Maintenance'
    '{A2E30F80-D7D1-4D17-8C1F-2B4A2F7C5E1D}' = 'Unknown CSE'
    '{00000000-0000-0000-0000-000000000000}' = 'Unknown CSE'
    '{E437BC1C-AA7D-11D2-A38B-00C04F991E27}' = 'Internet Explorer ZAK'
    '{D76B9641-23A2-4D9C-8F6A-AD88F8C6D684}' = 'Windows Installer'
    '{CDEAFC3D-948D-11D1-9F0C-00C04FC324A6}' = 'Folder Redirection'
    '{C631DF4E-2672-4199-BE2F-6AE127533A3D}' = 'Group Policy Preferences'
    '{B7B7E940-3F2C-47A8-8D00-E7A4C55B0D44}' = '802.3 Wired Network'
    '{C34B7505-2EB5-498B-9B66-9C9B9E7B1E9D}' = 'Wireless Network (IEEE 802.11)'
    '{16BE69FA-4209-4250-88BB-584F9BC4C8F1}' = 'Windows Firewall'
    '{A3F3B9E2-6B7D-4E1F-9C2A-8D4E5F6A7B8C}' = 'AppLocker (formerly SRP)'
    '{D6B49B1F-4C1A-4E9F-9F1E-8B7A6C5D4E3F}' = 'Software Restriction Policies'
    '{FB2C8C6A-4B7E-4E9F-9F1E-8B7A6C5D4E3F}' = 'Disk Quotas'
    '{ACDD5D64-75F3-4E9F-9F1E-8B7A6C5D4E3F}' = 'QoS Packet Scheduler'
}

function Get-CseName([string]$ns) {
    if (-not $ns) { return 'Unknown' }
    foreach ($k in $cseNames.Keys) {
        if ($ns -like "*$k*") { return $cseNames[$k] }
    }
    # try the qname attribute form: ns="http://www.microsoft.com/GroupPolicy/Settings/<Name>"
    if ($ns -match 'GroupPolicy/Settings/([A-Za-z0-9]+)') { return $Matches[1] }
    if ($ns -match 'GroupPolicy/([A-Za-z0-9]+)')         { return $Matches[1] }
    return ($ns -replace '^http://www\.microsoft\.com/','')
}

# Recursively flatten an XML subtree into leaf rows: path + value
function Get-LeafRows {
    param($node, [string]$prefix)
    $rows = New-Object System.Collections.Generic.List[object]
    if ($node -is [System.Xml.XmlElement]) {
        $hasElementChildren = @($node.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] }).Count -gt 0
        $path = if ($prefix) { "$prefix\$($node.LocalName)" } else { $node.LocalName }
        if (-not $hasElementChildren) {
            $text = ($node.InnerText).Trim()
            # gather attributes as part of the value
            $attrs = @($node.Attributes | Where-Object { $_.Name -notlike 'xmlns*' } | ForEach-Object { "$($_.LocalName)=$($_.Value)" }) -join '; '
            $val = (@($text, $attrs) | Where-Object { $_ }) -join ' | '
            $rows.Add([pscustomobject]@{ Setting = $path; Value = $val })
        } else {
            # element with both text and children: record its own text/attrs too
            $text = ($node.InnerText).Trim()
            $ownText = ''
            foreach ($cn in $node.ChildNodes) {
                if ($cn -is [System.Xml.XmlText] -and $cn.Value.Trim()) { $ownText += $cn.Value.Trim() }
            }
            $attrs = @($node.Attributes | Where-Object { $_.Name -notlike 'xmlns*' } | ForEach-Object { "$($_.LocalName)=$($_.Value)" }) -join '; '
            $own = (@($ownText, $attrs) | Where-Object { $_ }) -join ' | '
            if ($own) { $rows.Add([pscustomobject]@{ Setting = $path; Value = $own }) }
            foreach ($child in $node.ChildNodes) {
                if ($child -is [System.Xml.XmlElement]) {
                    # @() forces an array: a single returned row is unrolled to a bare object, which AddRange rejects
                    foreach ($sub in @(Get-LeafRows -node $child -prefix $path)) { $rows.Add($sub) }
                }
            }
        }
    }
    return $rows
}

function Safe-FileName([string]$name) {
    # Replace invalid chars AND wildcard brackets, trim trailing dots/spaces, cap length
    $bad = [IO.Path]::GetInvalidFileNameChars() + [char[]]'[]'
    $out = -join ($name.ToCharArray() | ForEach-Object { if ($bad -contains $_) { '_' } else { $_ } })
    $out = $out.Trim().TrimEnd('.')
    if ($out.Length -gt 120) { $out = $out.Substring(0,120) }
    if (-not $out) { $out = 'GPO' }
    return $out
}
#endregion

#region ---------- EXPORT ----------
$gpos = Get-GPO -All -Domain $Domain -Server $dc
Write-Host "Found $($gpos.Count) GPOs. Exporting settings..." -ForegroundColor Cyan

$allSettings   = New-Object System.Collections.Generic.List[object]
$gpoSummary    = New-Object System.Collections.Generic.List[object]
$gpoLinks      = New-Object System.Collections.Generic.List[object]
$readErrors    = New-Object System.Collections.Generic.List[object]
$counter       = 0

foreach ($g in $gpos) {
    $counter++
    Write-Progress -Activity "Exporting GPO settings" -Status "$($g.DisplayName)" -PercentComplete (($counter / $gpos.Count) * 100)

    try   { $xml = [xml](Get-GPOReport -Guid $g.Id -Domain $Domain -Server $dc -ReportType Xml) }
    catch {
        $readErrors.Add([pscustomobject]@{ GPO = $g.DisplayName; GUID = $g.Id; Error = $_.Exception.Message })
        continue
    }
    $r = $xml.GPO

    # Links
    $links = @($r.LinksTo | Where-Object { $_ -and $_.SOMPath })
    foreach ($l in $links) {
        $gpoLinks.Add([pscustomobject]@{
            GPO = $g.DisplayName; GUID = $g.Id; Scope = $l.SOMPath
            Enabled = $l.Enabled; Enforced = $l.NoOverride
        })
    }
    $linkStr = ($links | ForEach-Object { $_.SOMPath }) -join '; '

    # Per-GPO reports
    if (-not $SkipPerGpoReports) {
        $safe = Safe-FileName $g.DisplayName
        # GUID suffix keeps names unique; [IO.File] writes literally (no wildcard handling of [ ] in names)
        $baseName = "$safe`_$($g.Id.ToString().Substring(0,8))"
        foreach ($fmt in 'Xml','Html') {
            try {
                $content = Get-GPOReport -Guid $g.Id -Domain $Domain -Server $dc -ReportType $fmt
                [IO.File]::WriteAllText((Join-Path $reportsDir "$baseName.$($fmt.ToLower())"), ($content -join "`r`n"), (New-Object Text.UTF8Encoding($true)))
            } catch {
                $readErrors.Add([pscustomobject]@{ GPO = $g.DisplayName; GUID = $g.Id; Error = "Per-GPO $fmt report write failed: $($_.Exception.Message)" })
            }
        }
    }

    # Settings extraction
    $compCount = 0; $userCount = 0
    foreach ($scope in 'Computer','User') {
        $section = $r.$scope
        if (-not $section) { continue }
        foreach ($ext in @($section.ExtensionData | Where-Object { $_ })) {
            $extName = Get-CseName $ext.Name
            $rows = @(Get-LeafRows -node $ext -prefix '')
            foreach ($row in $rows) {
                $allSettings.Add([pscustomobject]@{
                    GPO        = $g.DisplayName
                    GUID       = $g.Id
                    Scope      = $scope
                    Extension  = $extName
                    Setting    = ($row.Setting -replace '^ExtensionData\\(Extension\\)?','')
                    Value      = $row.Value
                    Links      = if ($IncludeGpoLinks) { $linkStr } else { '' }
                })
            }
            if ($scope -eq 'Computer') { $compCount += $rows.Count } else { $userCount += $rows.Count }
        }
    }

    $gpoSummary.Add([pscustomobject]@{
        Name             = $g.DisplayName
        GUID             = $g.Id
        Status           = $g.GpoStatus
        Owner            = $g.Owner
        Modified         = $g.ModificationTime
        LinkCount        = $links.Count
        ComputerSettings = $compCount
        UserSettings     = $userCount
        TotalSettings    = $compCount + $userCount
        Description      = $g.Description
    })
}
Write-Progress -Activity "Exporting GPO settings" -Completed

# Save CSVs
$allSettings | Export-Csv "$OutputPath\GPO_AllSettings.csv" -NoTypeInformation -Encoding UTF8
$gpoSummary  | Export-Csv "$OutputPath\GPO_Summary.csv"     -NoTypeInformation -Encoding UTF8
$gpoLinks    | Export-Csv "$OutputPath\GPO_Links.csv"       -NoTypeInformation -Encoding UTF8
if ($readErrors.Count) { $readErrors | Export-Csv "$OutputPath\GPO_ReadErrors.csv" -NoTypeInformation -Encoding UTF8 }

# Settings by category (extension x scope counts)
$byCategory = $allSettings | Group-Object Extension, Scope | ForEach-Object {
    [pscustomobject]@{
        Extension = $_.Group[0].Extension
        Scope     = $_.Group[0].Scope
        SettingCount = $_.Count
        GPOs      = @($_.Group | Select-Object -ExpandProperty GPO -Unique).Count
    }
} | Sort-Object Scope, Extension
$byCategory | Export-Csv "$OutputPath\GPO_SettingsByCategory.csv" -NoTypeInformation -Encoding UTF8
#endregion

#region ---------- HTML REPORT ----------
$css = @"
<style>
body{font-family:Segoe UI,Arial;margin:24px;color:#222}
h1{color:#1f3b57} h2{color:#1f3b57;border-bottom:2px solid #1f3b57;padding-bottom:4px;margin-top:32px}
table{border-collapse:collapse;font-size:12px;margin:8px 0;width:100%}
th{background:#1f3b57;color:#fff;padding:5px;text-align:left} td{border:1px solid #ccc;padding:4px;vertical-align:top}
tr:nth-child(even){background:#f4f7fa}
</style>
"@

$summary = [pscustomobject]@{
    TotalGPOs        = $gpoSummary.Count
    GPOsWithSettings = @($gpoSummary | Where-Object { $_.TotalSettings -gt 0 }).Count
    TotalSettingRows = $allSettings.Count
    ReadErrors       = $readErrors.Count
    UnlinkedGPOs     = @($gpoSummary | Where-Object { $_.LinkCount -eq 0 }).Count
    Exported         = Get-Date
}

$html = @()
$html += "<html><head><meta charset='utf-8'><title>GPO Settings Export</title>$css</head><body>"
$html += "<h1>GPO Settings Export - $Domain</h1><p>Generated $(Get-Date) by $RunAs on $env:COMPUTERNAME (domain source: $DomainSource; DC: $dc)</p>"
$html += "<h2>Summary</h2>" + ($summary | ConvertTo-Html -Fragment)
if ($readErrors.Count) {
    $html += "<h2>Read Errors (GPOs that could not be exported)</h2>" + ($readErrors | ConvertTo-Html -Fragment)
}
$html += "<h2>Settings by Category</h2>" + ($byCategory | ConvertTo-Html -Fragment)
$html += "<h2>GPO Summary</h2>" + ($gpoSummary | Select-Object Name,Status,Owner,Modified,LinkCount,ComputerSettings,UserSettings,TotalSettings,Description | ConvertTo-Html -Fragment)
$html += "<h2>GPO Links</h2>" + ($gpoLinks | ConvertTo-Html -Fragment)
$html += "<h2>All Settings (one row per setting)</h2>"
if ($allSettings.Count -gt 0) {
    $html += ($allSettings | Select-Object GPO,Scope,Extension,Setting,Value | ConvertTo-Html -Fragment)
}
$html += "</body></html>"
($html -join "`n") | Out-File "$OutputPath\GPO_Settings_Export.html" -Encoding utf8
#endregion

Write-Host "`nDone. Exported $($allSettings.Count) setting rows from $($gpoSummary.Count) GPOs." -ForegroundColor Green
Write-Host "Files in $OutputPath :" -ForegroundColor Green
Get-ChildItem $OutputPath | Select-Object Name, Length | Format-Table -AutoSize
if ($Interactive) { Invoke-Item "$OutputPath\GPO_Settings_Export.html" }

Write $OutputPath 
