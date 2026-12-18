#Requires -Version 5.1
<#
	Joshua Selinger with AI(.)  Simple export and report V1
.SYNOPSIS  Export Entra ID Conditional Access policies for offline review.
.EXAMPLE   .\Export-CAPolicies.ps1 -TenantId contoso.onmicrosoft.com -Report -ResolveNames
    -Report and -ResolveNames are ON by default. Turn them off with -Report:$false / -ResolveNames:$false.
	
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$OutputPath = ".\CA-Export-$(Get-Date -Format 'yyyyMMdd-HHmm')",
    [switch]$Report = $true,
    [switch]$ResolveNames = $true
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force
}
Import-Module Microsoft.Graph.Authentication

# --- Authenticate (delegated, interactive) ---
$scopes = @('Policy.Read.All')
if ($ResolveNames) { $scopes += 'Directory.Read.All', 'Application.Read.All' }
$conn = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $conn.TenantId = $TenantId }
Connect-MgGraph @conn

function Get-GraphAll {
    param([string]$Uri)
    $items = @()
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        $items += $r.value
        $Uri = $r.'@odata.nextLink'
    }
    $items
}

# --- Download policies ---
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$policies = Get-GraphAll 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
Write-Host "Retrieved $($policies.Count) policies"

$policies | ConvertTo-Json -Depth 20 |
    Out-File (Join-Path $OutputPath 'ConditionalAccessPolicies.json') -Encoding utf8

$permDir = Join-Path $OutputPath 'policies'
New-Item -ItemType Directory -Path $permDir -Force | Out-Null
foreach ($p in $policies) {
    # strip characters that are invalid in file names, collapse whitespace, trim trailing dots/spaces
    $safe = ($p.displayName -replace '[\\/:*?"<>|\[\]\r\n]', '_' -replace '\s+', ' ').Trim().TrimEnd('.')
    if ($safe.Length -gt 100) { $safe = $safe.Substring(0, 100) }
    $file = Join-Path $permDir "$safe ($($p.id.Substring(0,8))).json"
    $p | ConvertTo-Json -Depth 20 |
        Out-File -LiteralPath $file -Encoding utf8
}

# Also save named locations (policies reference them by ID)
$locations = Get-GraphAll 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations'
$locations | ConvertTo-Json -Depth 20 |
    Out-File (Join-Path $OutputPath 'NamedLocations.json') -Encoding utf8

if (-not $Report) { Write-Host "Done. Output: $OutputPath"; return }

# --- Name resolution helpers ---
$guid  = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$cache = @{}
$locMap = @{}; foreach ($l in $locations) { $locMap[$l.id] = $l.displayName }
$roleMap = @{}
if ($ResolveNames) {
    foreach ($r in (Get-GraphAll 'https://graph.microsoft.com/v1.0/directoryRoleTemplates')) {
        $roleMap[$r.id] = $r.displayName
    }
}

function Resolve-Id {
    param($Id, [string]$Kind)
    if ($Id -notmatch $guid) { return $Id }            # All, None, GuestsOrExternalUsers, Office365...
    if ($Kind -eq 'location' -and $locMap[$Id]) { return $locMap[$Id] }
    if (-not $ResolveNames) { return $Id }
    $key = "$Kind|$Id"
    if ($cache.ContainsKey($key)) { return $cache[$key] }
    $name = $Id
    try {
        switch ($Kind) {
            'user'  { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/users/{0}?$select=displayName,userPrincipalName' -f $Id); $name = "$($o.displayName) <$($o.userPrincipalName)>" }
            'group' { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/groups/{0}?$select=displayName' -f $Id); $name = $o.displayName }
            'role'  { if ($roleMap[$Id]) { $name = $roleMap[$Id] } }
            'app'   { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/servicePrincipals?$filter=appId eq ''{0}''&$select=displayName' -f $Id); if ($o.value) { $name = $o.value[0].displayName } }
        }
    } catch { }   # deleted object or no permission: keep GUID
    $cache[$key] = $name
    $name
}

function J {
    param($List, [string]$Kind)
    if (-not $List) { return '' }
    (@($List) | ForEach-Object { Resolve-Id $_ $Kind }) -join '; '
}

# --- Flatten to rows ---
$rows = foreach ($p in $policies) {
    $c = $p.conditions; $g = $p.grantControls; $s = $p.sessionControls
    $sif = if ($s.signInFrequency.isEnabled) { "$($s.signInFrequency.value) $($s.signInFrequency.type)" } else { '' }
    [pscustomobject][ordered]@{
        Name            = $p.displayName
        State           = $p.state
        Id              = $p.id
        Created         = $p.createdDateTime
        Modified        = $p.modifiedDateTime
        IncludeUsers    = J $c.users.includeUsers 'user'
        ExcludeUsers    = J $c.users.excludeUsers 'user'
        IncludeGroups   = J $c.users.includeGroups 'group'
        ExcludeGroups   = J $c.users.excludeGroups 'group'
        IncludeRoles    = J $c.users.includeRoles 'role'
        ExcludeRoles    = J $c.users.excludeRoles 'role'
        IncludeApps     = J $c.applications.includeApplications 'app'
        ExcludeApps     = J $c.applications.excludeApplications 'app'
        UserActions     = (@($c.applications.includeUserActions) -join '; ')
        ClientAppTypes  = (@($c.clientAppTypes) -join '; ')
        IncludePlatforms= (@($c.platforms.includePlatforms) -join '; ')
        ExcludePlatforms= (@($c.platforms.excludePlatforms) -join '; ')
        IncludeLocations= J $c.locations.includeLocations 'location'
        ExcludeLocations= J $c.locations.excludeLocations 'location'
        UserRisk        = (@($c.userRiskLevels) -join '; ')
        SignInRisk      = (@($c.signInRiskLevels) -join '; ')
        GrantOperator   = $g.operator
        GrantControls   = (@($g.builtInControls) -join '; ')
        AuthStrength    = $g.authenticationStrength.displayName
        SignInFrequency = $sif
        PersistentBrowser = $s.persistentBrowser.mode
        AppEnforcedRestrictions = $s.applicationEnforcedRestrictions.isEnabled
        CloudAppSecurity = $s.cloudAppSecurity.cloudAppSecurityType
    }
}

$rows | Export-Csv (Join-Path $OutputPath 'ConditionalAccessPolicies.csv') -NoTypeInformation -Encoding utf8

# --- HTML report ---
$enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
$counts = $rows | Group-Object State | ForEach-Object { "$($_.Name): $($_.Count)" }
$html = [System.Text.StringBuilder]::new()
[void]$html.Append(@"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Conditional Access Report</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}
h1{margin-bottom:4px} .meta{color:#666;margin-bottom:20px}
.policy{border:1px solid #ddd;border-radius:6px;margin:12px 0;padding:12px}
.policy h3{margin:0 0 8px} .tag{padding:2px 8px;border-radius:10px;font-size:12px;color:#fff}
.enabled{background:#2e7d32}.disabled{background:#757575}.enabledForReportingButNotEnforced{background:#ef6c00}
table{border-collapse:collapse;width:100%} td{border-top:1px solid #eee;padding:4px 8px;vertical-align:top}
td:first-child{width:200px;font-weight:600;color:#444}
</style></head><body>
<h1>Conditional Access Policy Report</h1>
<div class="meta">Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') | $($rows.Count) policies | $(& $enc ($counts -join ', '))</div>
"@)

foreach ($r in ($rows | Sort-Object State, Name)) {
    [void]$html.Append("<div class='policy'><h3>$(& $enc $r.Name) <span class='tag $($r.State)'>$(& $enc $r.State)</span></h3><table>")
    foreach ($prop in $r.PSObject.Properties) {
        if ($prop.Name -in 'Name','State') { continue }
        if ([string]::IsNullOrWhiteSpace([string]$prop.Value)) { continue }
        [void]$html.Append("<tr><td>$($prop.Name)</td><td>$(& $enc $prop.Value)</td></tr>")
    }
    [void]$html.Append('</table></div>')
}
[void]$html.Append('</body></html>')
$html.ToString() | Out-File (Join-Path $OutputPath 'ConditionalAccessReport.html') -Encoding utf8

Write-Host "Done. Output: $((Resolve-Path $OutputPath).Path)"