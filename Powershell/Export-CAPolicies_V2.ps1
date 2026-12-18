#Requires -Version 5.1
<#
	Joshua Selinger with AI(.)  Simple export and FULL HTML report V2.1
.SYNOPSIS
    Export Entra ID Conditional Access policies for offline review and build an interactive HTML report.

.DESCRIPTION
    Signs in to Microsoft Graph (delegated, interactive), downloads every Conditional Access policy and
    named location, and writes:
      ConditionalAccessPolicies.json     raw export of all policies
      policies\<name> (<id>).json        one raw file per policy (good for diffing)
      NamedLocations.json                named locations referenced by the policies
      ConditionalAccessPolicies.csv      flattened view for Excel            (-Report)
      ConditionalAccessReport.html       interactive single-file report      (-Report)
    The report title shows the tenant name (read from Graph /organization, or -TenantName).
    -Report and -ResolveNames are ON by default. Turn them off with -Report:$false / -ResolveNames:$false.

.PARAMETER TenantId     Tenant ID or domain to sign in to (optional).
.PARAMETER TenantName   Overrides the tenant name shown in the report title.
.PARAMETER OutputPath   Output folder. Default: .\CA-Export-<tenant>-<timestamp>
.PARAMETER Report       Build CSV + HTML report. Default $true.
.PARAMETER ResolveNames Resolve user/group/role/app GUIDs to names. Default $true.

.EXAMPLE
    .\Export-CAPolicies.ps1
.EXAMPLE
    .\Export-CAPolicies.ps1 -TenantId contoso.onmicrosoft.com -TenantName "Contoso Ltd"
.EXAMPLE
    .\Export-CAPolicies.ps1 -Report:$false          # JSON only
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$TenantName,
    [string]$OutputPath,
    [bool]$Report = $true,
    [bool]$ResolveNames = $true
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force
}
Import-Module Microsoft.Graph.Authentication

# ---------------- Authenticate ----------------
$scopes = @('Policy.Read.All')
if ($ResolveNames -or $Report) { $scopes += 'Directory.Read.All', 'Application.Read.All' }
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

# ---------------- Tenant name ----------------
$tenantGuid = (Get-MgContext).TenantId
$tenantDisplay = $TenantName
if (-not $tenantDisplay) {
    try {
        $org = Get-GraphAll 'https://graph.microsoft.com/v1.0/organization'
        if ($org) { $tenantDisplay = $org[0].displayName; if ($org[0].id) { $tenantGuid = $org[0].id } }
    } catch { Write-Warning "Could not read tenant name from /organization: $($_.Exception.Message)" }
}
if (-not $tenantDisplay) { $tenantDisplay = if ($tenantGuid) { $tenantGuid } else { 'Tenant' } }
Write-Host "Tenant: $tenantDisplay ($tenantGuid)"

# ---------------- Output folder ----------------
$tenantSafe = (($tenantDisplay -replace '[^A-Za-z0-9._-]+', '_').Trim('_'))
if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).Path "CA-Export-$tenantSafe-$(Get-Date -Format 'yyyyMMdd-HHmm')" }
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
function Save-Text([string]$Name, [string]$Text) {
    [System.IO.File]::WriteAllText((Join-Path $OutputPath $Name), $Text, $utf8Bom)
}

# ---------------- Download ----------------
$policies = @(Get-GraphAll 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies')
Write-Host "Retrieved $($policies.Count) policies"
$locations = @(Get-GraphAll 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations')
Write-Host "Retrieved $($locations.Count) named locations"

Save-Text 'ConditionalAccessPolicies.json' (ConvertTo-Json -InputObject $policies -Depth 20)
Save-Text 'NamedLocations.json' (ConvertTo-Json -InputObject $locations -Depth 20)

$permDir = Join-Path $OutputPath 'policies'
New-Item -ItemType Directory -Path $permDir -Force | Out-Null
foreach ($p in $policies) {
    $safe = ($p.displayName -replace '[\\/:*?"<>|\[\]\r\n]', '_' -replace '\s+', ' ').Trim().TrimEnd('.')
    if ($safe.Length -gt 100) { $safe = $safe.Substring(0, 100) }
    $file = "$safe ($($p.id.Substring(0,8))).json"
    Save-Text (Join-Path 'policies' $file) (ConvertTo-Json -InputObject $p -Depth 20)
}

if (-not $Report) { Write-Host "Done. Output: $OutputPath"; return }

# ---------------- Name resolution ----------------
$guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$names = [ordered]@{ users = [ordered]@{}; groups = [ordered]@{}; roles = [ordered]@{}; apps = [ordered]@{} }

function Get-Ids($Items) { @($Items) | Where-Object { $_ -and ($_ -match $guid) } }

if ($ResolveNames) {
    $ids = @{ users = @(); groups = @(); roles = @(); apps = @() }
    foreach ($p in $policies) {
        $c = $p.conditions
        $ids.users  += Get-Ids $c.users.includeUsers;  $ids.users  += Get-Ids $c.users.excludeUsers
        $ids.groups += Get-Ids $c.users.includeGroups; $ids.groups += Get-Ids $c.users.excludeGroups
        $ids.roles  += Get-Ids $c.users.includeRoles;  $ids.roles  += Get-Ids $c.users.excludeRoles
        $ids.apps   += Get-Ids $c.applications.includeApplications; $ids.apps += Get-Ids $c.applications.excludeApplications
    }
    foreach ($k in @($ids.Keys)) { $ids[$k] = @($ids[$k] | Sort-Object -Unique) }
    Write-Host "Resolving names: $($ids.users.Count) users, $($ids.groups.Count) groups, $($ids.roles.Count) roles, $($ids.apps.Count) apps"

    foreach ($id in $ids.users) {
        $names.users[$id] = $id
        try { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/users/{0}?$select=displayName,userPrincipalName' -f $id)
              $names.users[$id] = "$($o.displayName) <$($o.userPrincipalName)>" } catch { }
    }
    foreach ($id in $ids.groups) {
        $names.groups[$id] = $id
        try { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/groups/{0}?$select=displayName' -f $id)
              $names.groups[$id] = $o.displayName } catch { }
    }
    foreach ($id in $ids.roles) { $names.roles[$id] = $id }
    try {
        foreach ($r in (Get-GraphAll 'https://graph.microsoft.com/v1.0/directoryRoleTemplates')) {
            if ($names.roles.Contains($r.id)) { $names.roles[$r.id] = $r.displayName }
        }
    } catch { }
    foreach ($id in $ids.apps) {
        $names.apps[$id] = $id
        try { $o = Invoke-MgGraphRequest -Method GET -OutputType PSObject -Uri ('https://graph.microsoft.com/v1.0/servicePrincipals?$filter=appId eq ''{0}''&$select=displayName' -f $id)
              if ($o.value) { $names.apps[$id] = $o.value[0].displayName } } catch { }
    }
}

# ---------------- CSV (flattened) ----------------
$locMap = @{}; foreach ($l in $locations) { $locMap[$l.id] = $l.displayName }
function Nm([string]$Kind, $Id) {
    if ($Kind -eq 'loc') { if ($locMap.ContainsKey([string]$Id)) { return $locMap[[string]$Id] } else { return $Id } }
    $m = $names[$Kind]
    if ($m -and $m.Contains([string]$Id)) { return $m[[string]$Id] }
    $Id
}
function J($List, [string]$Kind) { if (-not $List) { return '' }; (@($List) | ForEach-Object { Nm $Kind $_ }) -join '; ' }

$rows = foreach ($p in $policies) {
    $c = $p.conditions; $g = $p.grantControls; $s = $p.sessionControls
    $sif = if ($s.signInFrequency.isEnabled) { "$($s.signInFrequency.value) $($s.signInFrequency.type)" } else { '' }
    [pscustomobject][ordered]@{
        Name = $p.displayName; State = $p.state; Id = $p.id; Created = $p.createdDateTime; Modified = $p.modifiedDateTime
        IncludeUsers = J $c.users.includeUsers 'users'; ExcludeUsers = J $c.users.excludeUsers 'users'
        IncludeGroups = J $c.users.includeGroups 'groups'; ExcludeGroups = J $c.users.excludeGroups 'groups'
        IncludeRoles = J $c.users.includeRoles 'roles'; ExcludeRoles = J $c.users.excludeRoles 'roles'
        IncludeApps = J $c.applications.includeApplications 'apps'; ExcludeApps = J $c.applications.excludeApplications 'apps'
        UserActions = (@($c.applications.includeUserActions) -join '; ')
        ClientAppTypes = (@($c.clientAppTypes) -join '; ')
        IncludePlatforms = (@($c.platforms.includePlatforms) -join '; '); ExcludePlatforms = (@($c.platforms.excludePlatforms) -join '; ')
        IncludeLocations = J $c.locations.includeLocations 'loc'; ExcludeLocations = J $c.locations.excludeLocations 'loc'
        UserRisk = (@($c.userRiskLevels) -join '; '); SignInRisk = (@($c.signInRiskLevels) -join '; ')
        GrantOperator = $g.operator; GrantControls = (@($g.builtInControls) -join '; '); AuthStrength = $g.authenticationStrength.displayName
        SignInFrequency = $sif; PersistentBrowser = $s.persistentBrowser.mode
        AppEnforcedRestrictions = $s.applicationEnforcedRestrictions.isEnabled; CloudAppSecurity = $s.cloudAppSecurity.cloudAppSecurityType
    }
}
$rows | Export-Csv -LiteralPath (Join-Path $OutputPath 'ConditionalAccessPolicies.csv') -NoTypeInformation -Encoding UTF8

# ---------------- Interactive HTML report ----------------
$data = [ordered]@{
    tenant    = $tenantDisplay
    tenantId  = $tenantGuid
    generated = (Get-Date).ToUniversalTime().ToString('o')
    policies  = $policies
    locations = $locations
    names     = $names
}
$json  = (ConvertTo-Json -InputObject $data -Depth 25 -Compress).Replace('</', '<\/')
$title = [System.Net.WebUtility]::HtmlEncode("$tenantDisplay - Conditional Access Report")

$template = @'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--ink:#1f2328;--mute:#667085;--line:#e3e6ea;--accent:#0b5cad;--ok:#2e7d32;--warn:#ef6c00;--off:#757575;--bad:#c62828}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink);font-size:14px}
header{background:linear-gradient(90deg,#0b2e4f,#0b5cad);color:#fff;padding:18px 28px}
header h1{margin:0;font-size:22px;font-weight:600}header .meta{opacity:.85;margin-top:4px;font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:2px;background:#fff;border-bottom:1px solid var(--line);padding:0 20px;position:sticky;top:0;z-index:5}
nav button{border:0;background:none;padding:12px 14px;cursor:pointer;font-size:14px;color:var(--mute);border-bottom:3px solid transparent}
nav button.on{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
main{padding:20px 28px;max-width:1500px;margin:0 auto}
h2{margin:0 0 4px;font-size:18px}h3{margin:18px 0 8px;font-size:15px}p.lead{color:var(--mute);margin:0 0 14px;max-width:900px}
.grid{display:grid;gap:14px}.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.two{grid-template-columns:repeat(auto-fit,minmax(380px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}
.kpi b{display:block;font-size:28px;line-height:1.1}.kpi span{color:var(--mute);font-size:12px}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;color:#fff;white-space:nowrap}
.tag.enabled{background:var(--ok)}.tag.enabledForReportingButNotEnforced{background:var(--warn)}.tag.disabled{background:var(--off)}
.chip{display:inline-block;padding:1px 7px;margin:1px 2px 1px 0;border-radius:4px;font-size:12px;background:#eef1f5;border:1px solid #dde2e8}
.chip.inc{background:#e8f4ea;border-color:#c5e1c9}.chip.exc{background:#fdecea;border-color:#f3c6c1}.chip.unr{font-style:italic;border-style:dashed}
.bar{display:flex;align-items:center;gap:8px;margin:4px 0;font-size:13px}.bar .lbl{width:170px;flex:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar .trk{flex:1;background:#eef1f5;border-radius:4px;height:14px}.bar .fill{height:14px;border-radius:4px}.bar .n{width:28px;text-align:right;color:var(--mute)}
.sev{display:inline-block;width:62px;text-align:center;border-radius:4px;font-size:11px;padding:2px 0;color:#fff;margin-right:8px}
.sev.high{background:var(--bad)}.sev.med{background:var(--warn)}.sev.low{background:#1565c0}.sev.info{background:var(--off)}.sev.ok{background:var(--ok)}
.find{padding:10px 0;border-top:1px solid var(--line)}.find:first-child{border-top:0}.find .d{color:var(--mute);margin:4px 0 0 70px}
table.t{border-collapse:collapse;width:100%;font-size:13px}table.t th,table.t td{border-bottom:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top}
table.t th{background:#fafbfc;position:sticky;top:46px}
.scroll{overflow:auto;max-height:78vh;border:1px solid var(--line);border-radius:8px;background:#fff}
table.m{border-collapse:separate;border-spacing:0;font-size:12px}table.m th,table.m td{padding:0;text-align:center}
table.m th.rowh{text-align:left;padding:2px 8px;white-space:nowrap;position:sticky;left:0;background:#fff;z-index:2;border-right:1px solid var(--line);max-width:300px;overflow:hidden;text-overflow:ellipsis}
table.m th.colh{height:150px;vertical-align:bottom;position:sticky;top:0;background:#fff;z-index:3}
table.m th.colh div{writing-mode:vertical-rl;transform:rotate(180deg);white-space:nowrap;max-height:145px;overflow:hidden;padding:4px 2px;font-weight:500}
table.m td{width:22px;min-width:22px;height:22px;border:1px solid #fff;cursor:default;font-weight:700;font-size:11px;color:#fff}
.c-I{background:#43a047}.c-E{background:#e53935}.c-IE{background:#8e24aa}
.k-conf{background:#e53935}.k-dupb{background:#7b1fa2}.k-stack{background:#1e88e5}.k-sess{background:#00acc1}.k-self{background:#cfd8dc}
.fp td.g1{background:#1e88e5}.fp td.g2{background:#43a047}.fp td.g3{background:#fb8c00}.fp td.g4{background:#8e24aa}.fp td.g5{background:#e53935}.fp td.g6{background:#00897b}
.fp th.gh{text-align:center;color:#fff;font-size:11px;padding:3px}
.legend{display:flex;gap:14px;flex-wrap:wrap;margin:8px 0 12px;color:var(--mute);font-size:12px}.legend i{display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:5px;vertical-align:-2px}
details.pol{background:#fff;border:1px solid var(--line);border-radius:8px;margin:8px 0}details.pol>summary{cursor:pointer;padding:10px 14px;list-style:none}
details.pol>summary:hover{background:#fafbfc}details.pol .body{padding:4px 16px 14px}
.sentence{background:#f3f7fc;border-left:3px solid var(--accent);padding:8px 12px;margin:6px 0 10px;border-radius:0 4px 4px 0}
pre{background:#0d1117;color:#d6deeb;padding:10px;border-radius:6px;overflow:auto;max-height:340px;font-size:12px}
select,input[type=text]{padding:6px 8px;border:1px solid #cfd5dc;border-radius:5px;font-size:13px;background:#fff}
.ctl{display:flex;flex-wrap:wrap;gap:12px;align-items:end;margin-bottom:12px}.ctl label{display:flex;flex-direction:column;font-size:12px;color:var(--mute);gap:3px}
.res-block{background:#fdecea;border:1px solid #f3c6c1}.res-ok{background:#e8f4ea;border:1px solid #c5e1c9}
.note{color:var(--mute);font-size:12px}.pairbox{background:#fffbea;border:1px solid #f0e2a0;border-radius:8px;padding:10px 14px;margin-top:10px}
svg text{font-family:Segoe UI,Roboto,Arial,sans-serif}
@media print{nav,.ctl{display:none}header{background:#0b2e4f;-webkit-print-color-adjust:exact;print-color-adjust:exact}.scroll{max-height:none;overflow:visible}main{padding:6px}}
</style></head><body>
<header><h1>__TITLE__</h1><div class="meta" id="gen"></div></header><nav id="nav"></nav><main id="main"></main>
<script>
var DATA=/*__DATA__*/null;

var D=DATA||{policies:[],locations:[],names:{}};
var NM=D.names||{};
function A(x){if(x==null)return [];if(Array.isArray(x))return x;if(x&&Array.isArray(x.value))return x.value;return [x];}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function pd(v){if(v==null||v==='')return null;var m=/\/Date\((-?\d+)/.exec(String(v));var d=m?new Date(+m[1]):new Date(v);return isNaN(d.getTime())?null:d;}
function fd(d){return d?d.toISOString().slice(0,10):'-';}
var GUID=/^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/;
var KW={All:'All',None:'None',AllTrusted:'All trusted locations',GuestsOrExternalUsers:'Guests / external users',Office365:'Office 365 (app group)',MicrosoftAdminPortals:'Microsoft Admin Portals'};
var LOC={};A(D.locations).forEach(function(l){LOC[l.id]=l;});
var STATEL={enabled:'On',enabledForReportingButNotEnforced:'Report-only',disabled:'Off'};
function nm(kind,id){
  if(KW[id])return {t:KW[id],u:false,id:id};
  if(kind==='loc'&&LOC[id])return {t:LOC[id].displayName,u:false,id:id};
  if(GUID.test(id)){
    var m=(NM[kind+'s']||{})[id]; if(m&&m!==id) return {t:String(m).replace(/\s*<[^>]*>\s*$/,''),full:m,u:false,id:id};
    return {t:id.slice(0,8)+'\u2026 (unresolved)',full:id,u:true,id:id};
  }
  return {t:id,u:false,id:id};
}
var CL={mfa:'Require MFA',compliantDevice:'Compliant device',domainJoinedDevice:'Hybrid-joined device',approvedApplication:'Approved client app',compliantApplication:'App protection policy',passwordChange:'Password change',block:'Block access',riskRemediation:'Risk remediation'};
function norm(p,i){
  var c=p.conditions||{},u=c.users||{},ap=c.applications||{},l=c.locations||{},pl=c.platforms||{},g=p.grantControls||{},s=p.sessionControls||{};
  var o={p:p,i:i,id:p.id,name:p.displayName||'(unnamed)',state:p.state,created:pd(p.createdDateTime),modified:pd(p.modifiedDateTime)};
  o.incU=A(u.includeUsers);o.excU=A(u.excludeUsers);o.incG=A(u.includeGroups);o.excG=A(u.excludeGroups);o.incR=A(u.includeRoles);o.excR=A(u.excludeRoles);
  function gt(x){return x?String(x.guestOrExternalUserTypes||'').split(',').filter(Boolean):[];}
  o.incGuest=gt(u.includeGuestsOrExternalUsers);o.excGuest=gt(u.excludeGuestsOrExternalUsers);
  o.incA=A(ap.includeApplications);o.excA=A(ap.excludeApplications);o.acts=A(ap.includeUserActions);o.authCtx=A(ap.includeAuthenticationContextClassReferences);
  o.incL=A(l.includeLocations);o.excL=A(l.excludeLocations);o.hasLoc=o.incL.length+o.excL.length>0;
  o.incP=A(pl.includePlatforms);o.excP=A(pl.excludePlatforms);
  o.cat=A(c.clientAppTypes);o.ur=A(c.userRiskLevels);o.sr=A(c.signInRiskLevels);
  o.devFilter=!!(c.devices&&c.devices.deviceFilter);
  o.ctl=A(g.builtInControls);o.op=g.operator||'OR';
  o.strength=g.authenticationStrength&&g.authenticationStrength.displayName||null;
  o.tou=A(g.termsOfUse);
  o.block=o.ctl.indexOf('block')>=0;
  o.mfa=o.ctl.indexOf('mfa')>=0||!!o.strength;
  var ses=[];
  if(s.signInFrequency&&s.signInFrequency.isEnabled)ses.push('Sign-in frequency '+(s.signInFrequency.value!=null?s.signInFrequency.value+' '+s.signInFrequency.type:s.signInFrequency.frequencyInterval||''));
  if(s.persistentBrowser&&s.persistentBrowser.isEnabled)ses.push('Persistent browser: '+s.persistentBrowser.mode);
  if(s.applicationEnforcedRestrictions&&s.applicationEnforcedRestrictions.isEnabled)ses.push('App-enforced restrictions');
  if(s.cloudAppSecurity&&s.cloudAppSecurity.isEnabled)ses.push('Defender for Cloud Apps: '+(s.cloudAppSecurity.cloudAppSecurityType||''));
  if(s.disableResilienceDefaults)ses.push('Resilience defaults disabled');
  if(s.secureSignInSession&&s.secureSignInSession.isEnabled)ses.push('Secure sign-in session');
  o.ses=ses;
  var gl=[];
  if(o.block)gl.push('Block access');else{o.ctl.forEach(function(x){gl.push(CL[x]||x);});if(o.strength)gl.push('Auth strength: '+o.strength);if(o.tou.length)gl.push('Terms of use');}
  o.grant=gl;
  o.outcomes=gl.concat(ses);
  if(!o.outcomes.length)o.outcomes=['No controls'];
  o.allUsers=o.incU.indexOf('All')>=0;
  o.allApps=o.incA.indexOf('All')>=0;
  return o;
}
var P=A(D.policies).map(norm);
var NOW=pd(D.generated)||new Date();
function tgtKinds(o){var k=[];if(o.allUsers)k.push('All users');else{if(o.incU.length&&o.incU[0]!=='None')k.push('Specific users');if(o.incG.length)k.push('Groups');if(o.incR.length)k.push('Directory roles');}
  if(o.incGuest.length||o.incU.indexOf('GuestsOrExternalUsers')>=0)k.push('Guests / external');if(!k.length)k.push('Nobody');return k;}
/* ---------- scope universes (shared by overlap + what-if) ---------- */
var PLAT=['android','iOS','windows','macOS','linux','windowsPhone'];
var CATS=['browser','mobileAppsAndDesktopClients','exchangeActiveSync','other'];
var RISK=['none','low','medium','high'];
var O365=['00000002-0000-0ff1-ce00-000000000000','00000003-0000-0ff1-ce00-000000000000'];
function locTrusted(id){return !!(LOC[id]&&LOC[id].isTrusted);}
function mLoc(o,sc){ /* sc: 'unk' or location id */
  if(!o.hasLoc)return true;
  var tr=sc!=='unk'&&locTrusted(sc);
  function hit(list){return list.some(function(x){return x==='All'||x===sc||(x==='AllTrusted'&&tr);});}
  var inc=o.incL.length?hit(o.incL):true;
  return inc&&!hit(o.excL);
}
function mPlat(o,sc){var inc=!o.incP.length||o.incP.indexOf('all')>=0||o.incP.indexOf(sc)>=0;return inc&&o.excP.indexOf(sc)<0;}
function mCat(o,sc){return !o.cat.length||o.cat.indexOf('all')>=0||o.cat.indexOf(sc)>=0;}
function mUR(o,sc){return !o.ur.length||o.ur.indexOf(sc)>=0;}
function mSR(o,sc){return !o.sr.length||o.sr.indexOf(sc)>=0;}
function locUni(){return ['unk'].concat(A(D.locations).map(function(l){return l.id;}));}
function locName(id){return id==='unk'?'Unknown / untrusted location':(LOC[id]?LOC[id].displayName:id);}
/* who / what token sets */
function whoTok(o){var t=[];if(o.allUsers)t.push('All');o.incU.forEach(function(x){if(x!=='All'&&x!=='None'&&x!=='GuestsOrExternalUsers')t.push('u:'+x);});o.incG.forEach(function(x){t.push('g:'+x);});o.incR.forEach(function(x){t.push('r:'+x);});o.incGuest.forEach(function(x){t.push('x:'+x);});if(o.incU.indexOf('GuestsOrExternalUsers')>=0)t.push('x:any');return t;}
function whoExc(o){var t=[];o.excU.forEach(function(x){t.push('u:'+x);});o.excG.forEach(function(x){t.push('g:'+x);});o.excR.forEach(function(x){t.push('r:'+x);});o.excGuest.forEach(function(x){t.push('x:'+x);});return t;}
function tokLabel(t){var k=t.charAt(0),id=t.slice(2);if(t==='All')return 'All users';if(k==='u')return nm('user',id).t;if(k==='g')return 'Group: '+nm('group',id).t;if(k==='r')return 'Role: '+nm('role',id).t;if(k==='x')return 'Guests: '+id;return t;}
function appTok(o){var t=[];if(o.allApps)t.push('All');o.incA.forEach(function(x){if(x!=='All')t.push('a:'+x);});o.acts.forEach(function(x){t.push('act:'+x);});o.authCtx.forEach(function(x){t.push('ctx:'+x);});return t;}
function appExc(o){return o.excA.map(function(x){return 'a:'+x;});}
function aLabel(t){if(t==='All')return 'All cloud apps';var i=t.indexOf(':'),k=t.slice(0,i),id=t.slice(i+1);if(k==='a')return nm('app',id).t;if(k==='act')return 'Action: '+id;return 'Auth context '+id;}
function tokInter(a,b,wild,ex){ /* a,b token arrays; wildcard 'All' matches everything of same family */
  var out={};
  function fam(t){return t.charAt(0)==='a'&&t.charAt(1)===':'?'a':t.split(':')[0];}
  var aa=a.indexOf('All')>=0,bb=b.indexOf('All')>=0;
  if(aa&&bb)out['All']=1;
  if(aa)b.forEach(function(t){if(t!=='All'&&wild(t))out[t]=1;});
  if(bb)a.forEach(function(t){if(t!=='All'&&wild(t))out[t]=1;});
  a.forEach(function(t){if(t!=='All'&&b.indexOf(t)>=0)out[t]=1;});
  /* Office 365 group vs member apps */
  [[a,b],[b,a]].forEach(function(pr){if(pr[0].indexOf('a:Office365')>=0)pr[1].forEach(function(t){if(t.indexOf('a:')===0&&O365.indexOf(t.slice(2))>=0)out[t]=1;});});
  return Object.keys(out).filter(function(t){return ex.indexOf(t)<0;});
}
var OV={};
function overlap(a,b){
  var key=a.i+'-'+b.i;if(OV[key]!==undefined)return OV[key];
  var res=null;
  var users=tokInter(whoTok(a),whoTok(b),function(){return true;},whoExc(a).concat(whoExc(b)));
  if(users.length){
    var aa=appTok(a),bb=appTok(b);
    var apps=tokInter(aa,bb,function(t){return true;},appExc(a).concat(appExc(b)));
    if(apps.length){
      var locs=locUni().filter(function(s){return mLoc(a,s)&&mLoc(b,s);});
      var plats=PLAT.filter(function(s){return mPlat(a,s)&&mPlat(b,s);});
      var cats=CATS.filter(function(s){return mCat(a,s)&&mCat(b,s);});
      var ur=RISK.filter(function(s){return mUR(a,s)&&mUR(b,s);}),sr=RISK.filter(function(s){return mSR(a,s)&&mSR(b,s);});
      if(locs.length&&plats.length&&cats.length&&ur.length&&sr.length){
        var kind=(a.block&&b.block)?'dupb':((a.block||b.block)?'conf':'stack');
        res={users:users,apps:apps,locs:locs,plats:plats,cats:cats,kind:kind};
      }
    }
  }
  OV[key]=res;OV[b.i+'-'+a.i]=res;return res;
}

/* ---------- helpers ---------- */
function $(id){return document.getElementById(id);}
function chips(list,kind,cls){if(!list.length)return '<span class="note">-</span>';return list.map(function(id){var n=nm(kind,id);return '<span class="chip '+cls+(n.u?' unr':'')+'" title="'+esc(n.full||n.id)+'">'+esc(n.t)+'</span>';}).join('');}
function stateTag(s){return '<span class="tag '+esc(s)+'">'+esc(STATEL[s]||s)+'</span>';}
function bars(rows,colors){var mx=Math.max.apply(null,rows.map(function(r){return r[1];}).concat([1]));return rows.map(function(r,i){return '<div class="bar"><span class="lbl" title="'+esc(r[0])+'">'+esc(r[0])+'</span><span class="trk"><span class="fill" style="display:block;width:'+(100*r[1]/mx)+'%;background:'+(colors?colors[i%colors.length]:'#0b5cad')+'"></span></span><span class="n">'+r[1]+'</span></div>';}).join('');}
var PAL=['#1e88e5','#43a047','#fb8c00','#8e24aa','#e53935','#00897b','#6d4c41','#546e7a','#c0ca33','#d81b60'];
function donut(parts){var tot=parts.reduce(function(a,p){return a+p[1];},0)||1,a0=-Math.PI/2,s='<svg viewBox="-60 -60 120 120" width="150" height="150">';
  parts.forEach(function(p,i){if(!p[1])return;var a1=a0+2*Math.PI*p[1]/tot,lg=(a1-a0)>Math.PI?1:0;
    if(p[1]===tot){s+='<circle r="45" fill="none" stroke="'+p[2]+'" stroke-width="22"/>';}
    else s+='<path d="M'+(45*Math.cos(a0))+' '+(45*Math.sin(a0))+' A45 45 0 '+lg+' 1 '+(45*Math.cos(a1))+' '+(45*Math.sin(a1))+'" fill="none" stroke="'+p[2]+'" stroke-width="22"/>';a0=a1;});
  s+='<text y="6" text-anchor="middle" font-size="20" font-weight="700">'+tot+'</text></svg>';
  return '<div style="display:flex;gap:14px;align-items:center">'+s+'<div>'+parts.map(function(p){return '<div><i style="display:inline-block;width:11px;height:11px;border-radius:2px;background:'+p[2]+';margin-right:6px"></i>'+esc(p[0])+' <b>'+p[1]+'</b></div>';}).join('')+'</div></div>';}
function count(arr,f){var m={};arr.forEach(function(x){f(x).forEach(function(k){m[k]=(m[k]||0)+1;});});return Object.keys(m).map(function(k){return [k,m[k]];}).sort(function(a,b){return b[1]-a[1];});}
function act(){return P.filter(function(o){return o.state!=='disabled';});}
function enf(){return P.filter(function(o){return o.state==='enabled';});}
function sentence(o){
  function lst(ids,kind){return ids.map(function(i){return nm(kind,i).t;});}
  var who=[];if(o.allUsers)who.push('all users');else{who=who.concat(lst(o.incU.filter(function(x){return x!=='None';}),'user'));}
  who=who.concat(lst(o.incG,'group').map(function(x){return 'group '+x;}),lst(o.incR,'role').map(function(x){return 'role '+x;}));
  if(o.incGuest.length)who.push('guests/external ('+o.incGuest.join(', ')+')');
  var ex=lst(o.excU,'user').concat(lst(o.excG,'group').map(function(x){return 'group '+x;}),lst(o.excR,'role').map(function(x){return 'role '+x;}),o.excGuest.map(function(x){return 'external: '+x;}));
  var apps=o.allApps?'all cloud apps':(lst(o.incA,'app').join(', ')||'');
  if(o.acts.length)apps=(apps?apps+'; ':'')+'user action: '+o.acts.join(', ');
  if(o.authCtx.length)apps=(apps?apps+'; ':'')+'auth context '+o.authCtx.join(', ');
  var exa=lst(o.excA,'app');
  var cond=[];
  if(o.hasLoc){cond.push((o.incL.length?'from '+lst(o.incL,'loc').join(', '):'from any location')+(o.excL.length?' (except '+lst(o.excL,'loc').join(', ')+')':''));}
  if(o.incP.length)cond.push('on '+o.incP.join(', ')+(o.excP.length?' except '+o.excP.join(', '):''));else if(o.excP.length)cond.push('not on '+o.excP.join(', '));
  if(o.cat.length&&o.cat.indexOf('all')<0)cond.push('client: '+o.cat.join(', '));
  if(o.ur.length)cond.push('user risk '+o.ur.join('/'));if(o.sr.length)cond.push('sign-in risk '+o.sr.join('/'));
  if(o.devFilter)cond.push('device filter');
  var t='For <b>'+esc(who.join(', ')||'nobody')+'</b>'+(ex.length?' (excluding '+esc(ex.join(', '))+')':'')+' accessing <b>'+esc(apps||'no apps')+'</b>'+(exa.length?' (excluding '+esc(exa.join(', '))+')':'');
  if(cond.length)t+=', '+esc(cond.join(', '));
  t+=' &rarr; <b>'+esc(o.outcomes.join(o.block?'':(o.op==='AND'?' AND ':' OR ')))+'</b>';
  if(o.state!=='enabled')t+=' <i>('+esc(STATEL[o.state]||o.state)+')</i>';
  return t;
}
/* ---------- findings ---------- */
function findings(){
  var F=[],E=enf(),A_=act();
  function add(sev,t,d){F.push({sev:sev,t:t,d:d});}
  var ro=P.filter(function(o){return o.state==='enabledForReportingButNotEnforced';});
  if(ro.length)add('med',ro.length+' policies are report-only (not enforced)',ro.map(function(o){return o.name;}).join('; '));
  var di=P.filter(function(o){return o.state==='disabled';});
  if(di.length)add('low',di.length+' disabled policies',di.map(function(o){return o.name;}).join('; '));
  var legacy=E.filter(function(o){return o.block&&o.allUsers&&(o.cat.indexOf('exchangeActiveSync')>=0||o.cat.indexOf('other')>=0);});
  add(legacy.length?'ok':'high',legacy.length?'Legacy authentication is blocked':'No enforced policy blocks legacy authentication',legacy.length?legacy.map(function(o){return o.name;}).join('; '):'Look for a policy targeting Exchange ActiveSync / other clients with Block.');
  var adm=E.filter(function(o){return o.mfa&&(o.incR.length>0||o.allUsers)&&o.allApps;});
  var admR=E.filter(function(o){return o.mfa&&o.incR.length>0;});
  add(admR.length?'ok':(adm.length?'info':'high'),admR.length?'MFA required for directory roles':'No role-targeted MFA policy',admR.length?admR.map(function(o){return o.name;}).join('; '):(adm.length?'Admins are only covered by the all-users MFA policy.':'No enforced policy requires MFA for admins.'));
  var allMfa=E.filter(function(o){return o.mfa&&o.allUsers&&o.allApps;});
  add(allMfa.length?'ok':'med',allMfa.length?'MFA for all users on all apps exists':'No enforced "all users, all apps, MFA" policy',allMfa.map(function(o){return o.name;}).join('; ')||'Check that MFA coverage comes from another combination of policies.');
  var risk=E.filter(function(o){return o.ur.length||o.sr.length;});
  if(!risk.length)add('low','No risk-based policies enforced','Sign-in / user risk conditions require Entra ID P2.');
  /* exclusions */
  var ec={};E.forEach(function(o){o.excU.map(function(x){return 'user:'+x;}).concat(o.excG.map(function(x){return 'group:'+x;}),o.excR.map(function(x){return 'role:'+x;})).forEach(function(k){(ec[k]=ec[k]||[]).push(o.name);});});
  var allEx=Object.keys(ec).filter(function(k){return E.length>2&&ec[k].length>=Math.max(3,Math.ceil(E.length*0.5));});
  allEx.forEach(function(k){var i=k.indexOf(':'),kind=k.slice(0,i),id=k.slice(i+1);add('med','"'+nm(kind,id).t+'" is excluded from '+ec[k].length+' of '+E.length+' enforced policies','Common for break-glass accounts. If this is not an emergency account, review. Policies: '+ec[k].join('; '));});
  var un={};P.forEach(function(o){['user:'+o.excU.concat(o.incU).join(','),'group:'+o.excG.concat(o.incG).join(','),'role:'+o.excR.concat(o.incR).join(','),'app:'+o.excA.concat(o.incA).join(',')].forEach(function(s){var kind=s.split(':')[0];s.slice(kind.length+1).split(',').forEach(function(id){if(id&&nm(kind,id).u)un[kind+':'+id]=1;});});});
  var unk=Object.keys(un);if(unk.length)add('info',unk.length+' object(s) could not be resolved to a name','Deleted objects or missing permission: '+unk.map(function(k){return k.split(':')[0]+' '+k.split(':')[1];}).join('; '));
  /* overlaps */
  var cf=[],db=0,st=0;for(var i=0;i<A_.length;i++)for(var j=i+1;j<A_.length;j++){var r=overlap(A_[i],A_[j]);if(!r)continue;if(r.kind==='conf')cf.push([A_[i],A_[j]]);else if(r.kind==='dupb')db++;else st++;}
  if(cf.length)add('med',cf.length+' block-vs-grant policy pairs overlap','Block wins over any grant, so the grant policy is partly moot in the shared scope. Pairs: '+cf.slice(0,6).map(function(p){return p[0].name+' / '+p[1].name;}).join('; ')+(cf.length>6?' ...':''));
  if(db)add('info',db+' pairs of block policies overlap','Two blocks covering the same scope are redundant or intentional layering.');
  add('info',st+' pairs of policies stack (both apply)','See the Overlap tab for the scope each pair shares.');
  /* locations unused */
  var usedL={};P.forEach(function(o){o.incL.concat(o.excL).forEach(function(x){usedL[x]=1;});});
  var unusedL=A(D.locations).filter(function(l){return !usedL[l.id];});
  if(unusedL.length)add('low',unusedL.length+' named location(s) not used by any policy',unusedL.map(function(l){return l.displayName;}).join('; '));
  /* no controls */
  P.filter(function(o){return o.outcomes[0]==='No controls'&&o.state!=='disabled';}).forEach(function(o){add('med','"'+o.name+'" has no grant or session controls','It has no effect as configured.');});
  /* stale */
  var old=E.filter(function(o){return o.modified&&(NOW-o.modified)/864e5>365;});
  if(old.length)add('low',old.length+' enforced policies unchanged for over a year',old.map(function(o){return o.name+' ('+fd(o.modified)+')';}).join('; '));
  var rank={high:0,med:1,low:2,info:3,ok:4};F.sort(function(a,b){return rank[a.sev]-rank[b.sev];});
  return F;
}
var SEVL={high:'High',med:'Review',low:'Low',info:'Info',ok:'Good'};
/* ---------- tabs ---------- */
var T={};
T.overview=function(){
  var st=count(P,function(o){return [STATEL[o.state]||o.state];});
  var colr={'On':'#2e7d32','Report-only':'#ef6c00','Off':'#757575'};
  var outc=count(act(),function(o){return o.block?['Block']:(o.grant.length?o.grant.map(function(g){return g.replace(/^Auth strength:.*/,'Auth strength');}):(o.ses.length?['Session controls only']:['No controls']));});
  var kinds=count(act(),tgtKinds);
  var appK=count(act(),function(o){return [o.allApps?'All cloud apps':(o.incA.length?'Specific apps':'User actions / context')];});
  var cond=[['Location',P.filter(function(o){return o.hasLoc;}).length],['Platform',P.filter(function(o){return o.incP.length||o.excP.length;}).length],['Client app type',P.filter(function(o){return o.cat.length&&o.cat.indexOf('all')<0;}).length],['User risk',P.filter(function(o){return o.ur.length;}).length],['Sign-in risk',P.filter(function(o){return o.sr.length;}).length],['Device filter',P.filter(function(o){return o.devFilter;}).length]];
  var F=findings();var hi=F.filter(function(f){return f.sev==='high'||f.sev==='med';}).length;
  var ov=0;var A_=act();for(var i=0;i<A_.length;i++)for(var j=i+1;j<A_.length;j++)if(overlap(A_[i],A_[j]))ov++;
  var k=[[P.length,'Policies'],[enf().length,'Enforced'],[P.filter(function(o){return o.state==='enabledForReportingButNotEnforced';}).length,'Report-only'],[P.filter(function(o){return o.block;}).length,'Block policies'],[A(D.locations).length,'Named locations'],[ov,'Overlapping pairs'],[hi,'Items to review']];
  return '<h2>Overview</h2><p class="lead">Snapshot of '+P.length+' Conditional Access policies exported '+esc(fd(NOW))+'.</p><div class="grid kpis">'+k.map(function(x){return '<div class="card kpi"><b>'+x[0]+'</b><span>'+x[1]+'</span></div>';}).join('')+'</div>'+
  '<div class="grid two" style="margin-top:14px"><div class="card"><h3 style="margin-top:0">Policy state</h3>'+donut(st.map(function(s){return [s[0],s[1],colr[s[0]]||'#999'];}))+'</div>'+
  '<div class="card"><h3 style="margin-top:0">Who policies target (active)</h3>'+bars(kinds,PAL)+'</div>'+
  '<div class="card"><h3 style="margin-top:0">What policies enforce (active)</h3>'+bars(outc,PAL)+'</div>'+
  '<div class="card"><h3 style="margin-top:0">Apps targeted (active)</h3>'+bars(appK,PAL)+'<h3>Conditions used (all policies)</h3>'+bars(cond,['#546e7a'])+'</div></div>';
};
T.insights=function(){var F=findings();return '<h2>Insights</h2><p class="lead">Automatic checks over the exported configuration. These are prompts for review, not verdicts: they cannot see group membership or sign-in logs.</p><div class="card">'+F.map(function(f){return '<div class="find"><span class="sev '+f.sev+'">'+SEVL[f.sev]+'</span><b>'+esc(f.t)+'</b><div class="d">'+esc(f.d)+'</div></div>';}).join('')+'</div>';};
var FP=[['Users',1,[['All users',function(o){return o.allUsers;}],['Specific users',function(o){return o.incU.some(function(x){return x!=='All'&&x!=='None'&&x!=='GuestsOrExternalUsers';});}],['Groups',function(o){return o.incG.length>0;}],['Roles',function(o){return o.incR.length>0;}],['Guests',function(o){return o.incGuest.length>0||o.incU.indexOf('GuestsOrExternalUsers')>=0;}],['Has exclusions',function(o){return o.excU.length+o.excG.length+o.excR.length+o.excGuest.length>0;}]]],
 ['Apps',2,[['All apps',function(o){return o.allApps;}],['Specific apps',function(o){return o.incA.some(function(x){return x!=='All';});}],['App exclusions',function(o){return o.excA.length>0;}],['User actions',function(o){return o.acts.length>0||o.authCtx.length>0;}]]],
 ['Conditions',3,[['Location',function(o){return o.hasLoc;}],['Platform',function(o){return o.incP.length+o.excP.length>0;}],['Client type',function(o){return o.cat.length>0&&o.cat.indexOf('all')<0;}],['User risk',function(o){return o.ur.length>0;}],['Sign-in risk',function(o){return o.sr.length>0;}],['Device filter',function(o){return o.devFilter;}]]],
 ['Grant',4,[['Block',function(o){return o.block;}],['MFA / strength',function(o){return o.mfa;}],['Compliant / joined',function(o){return o.ctl.indexOf('compliantDevice')>=0||o.ctl.indexOf('domainJoinedDevice')>=0;}],['App protection',function(o){return o.ctl.indexOf('compliantApplication')>=0||o.ctl.indexOf('approvedApplication')>=0;}],['Risk remediation',function(o){return o.ctl.indexOf('riskRemediation')>=0||o.ctl.indexOf('passwordChange')>=0;}]]],
 ['Session',6,[['Any session control',function(o){return o.ses.length>0;}]]]];
T.fingerprint=function(){
  var h1='<tr><th class="rowh" rowspan="2">Policy</th><th class="colh" rowspan="2" style="width:70px"><div>State</div></th>',h2='<tr>';
  FP.forEach(function(g){h1+='<th class="gh" colspan="'+g[2].length+'" style="background:'+['','#1e88e5','#43a047','#fb8c00','#8e24aa','#e53935','#00897b'][g[1]]+'">'+g[0]+'</th>';g[2].forEach(function(c){h2+='<th class="colh"><div>'+esc(c[0])+'</div></th>';});});
  var rows=P.slice().sort(function(a,b){return (a.state===b.state?0:(a.state==='enabled'?-1:1))||a.name.localeCompare(b.name);}).map(function(o){var r='<tr><th class="rowh" title="'+esc(o.name)+'">'+esc(o.name)+'</th><td style="background:none;color:#000">'+stateTag(o.state)+'</td>';FP.forEach(function(g){g[2].forEach(function(c){var on=c[1](o);r+='<td class="'+(on?'g'+g[1]:'')+'" style="'+(on?'':'background:#f1f3f5')+'" title="'+esc(o.name+' - '+c[0]+': '+(on?'yes':'no'))+'">'+(on?'&#10003;':'')+'</td>';});});return r+'</tr>';}).join('');
  return '<h2>Policy fingerprint</h2><p class="lead">Each row is a policy and each column a feature it uses. Rows with the same pattern do similar things, so they are candidates for merging. Columns that are almost empty show unused capability.</p><div class="scroll fp"><table class="m"><thead>'+h1+'</tr>'+h2+'</tr></thead><tbody>'+rows+'</tbody></table></div>';
};
var OVSTATE='all';
T.overlap=function(){
  var L=(OVSTATE==='enf'?enf():act()).sort(function(a,b){return a.name.localeCompare(b.name);});
  var h='<tr><th class="rowh"></th>'+L.map(function(o){return '<th class="colh"><div title="'+esc(o.name)+'">'+esc(o.name)+'</div></th>';}).join('')+'</tr>';
  var cnt={conf:0,dupb:0,stack:0};
  var rows=L.map(function(a,i){return '<tr><th class="rowh" title="'+esc(a.name)+'">'+esc(a.name)+'</th>'+L.map(function(b,j){
    if(i===j)return '<td class="k-self"></td>';var r=overlap(a,b);if(!r)return '<td style="background:#f1f3f5"></td>';
    if(i<j)cnt[r.kind]++;var sym={conf:'!',dupb:'=',stack:'+'}[r.kind];
    return '<td class="k-'+r.kind+'" data-a="'+a.i+'" data-b="'+b.i+'" style="cursor:pointer" title="'+esc(a.name+' x '+b.name)+'">'+sym+'</td>';}).join('')+'</tr>';}).join('');
  return '<h2>Policy overlap</h2><p class="lead">Two policies overlap when at least one sign-in could match both: same users after exclusions, same apps, and a shared location, platform, client type and risk level. Click a cell for the shared scope. Group membership is not evaluated, so a group-based overlap is possible rather than certain.</p>'+
  '<div class="ctl"><label>Include<select id="ovsel"><option value="all"'+(OVSTATE==='all'?' selected':'')+'>Enforced + report-only</option><option value="enf"'+(OVSTATE==='enf'?' selected':'')+'>Enforced only</option></select></label></div>'+
  '<div class="legend"><span><i class="k-conf"></i>Block vs grant ('+cnt.conf+')</span><span><i class="k-dupb"></i>Two blocks ('+cnt.dupb+')</span><span><i class="k-stack"></i>Both grant, controls stack ('+cnt.stack+')</span><span><i style="background:#f1f3f5;border:1px solid #ddd"></i>No overlap</span></div>'+
  '<div class="scroll"><table class="m"><thead>'+h+'</thead><tbody>'+rows+'</tbody></table></div><div id="pairbox"></div>';
};
function pairDetail(a,b){
  var r=overlap(a,b);if(!r)return '';
  var lbl={conf:'Block vs grant: the block wins in the shared scope, so the grant control never gets a chance to apply there.',dupb:'Both policies block in the shared scope (redundant or intentional layering).',stack:'Both policies grant with controls: the user must satisfy both sets of controls.'}[r.kind];
  function lim(arr,f,max){return arr.slice(0,max).map(f).join(', ')+(arr.length>max?' (+'+(arr.length-max)+' more)':'');}
  var allL=locUni().length;
  return '<div class="pairbox"><b>'+esc(a.name)+'</b> '+stateTag(a.state)+' &times; <b>'+esc(b.name)+'</b> '+stateTag(b.state)+'<p>'+lbl+'</p><table class="t"><tr><td>Shared users</td><td>'+esc(lim(r.users,tokLabel,6))+'</td></tr><tr><td>Shared apps</td><td>'+esc(lim(r.apps,aLabel,6))+'</td></tr><tr><td>Shared locations</td><td>'+(r.locs.length===allL?'Any location':esc(lim(r.locs,locName,6)))+'</td></tr><tr><td>Shared platforms</td><td>'+(r.plats.length===PLAT.length?'Any':esc(r.plats.join(', ')))+'</td></tr><tr><td>Client types</td><td>'+(r.cats.length===CATS.length?'Any':esc(r.cats.join(', ')))+'</td></tr><tr><td>Controls A</td><td>'+esc(a.outcomes.join('; '))+'</td></tr><tr><td>Controls B</td><td>'+esc(b.outcomes.join('; '))+'</td></tr></table></div>';
}
var MXKIND='all';
T.matrix=function(){
  var objs={};function reg(kind,id,o,t){if(id==='All'||id==='None'||id==='GuestsOrExternalUsers'&&false)return;var k=kind+':'+id;var e=objs[k]=objs[k]||{kind:kind,id:id,m:{}};e.m[o.i]=(e.m[o.i]||'')+t;}
  P.forEach(function(o){o.incU.forEach(function(x){reg('user',x,o,'I');});o.excU.forEach(function(x){reg('user',x,o,'E');});o.incG.forEach(function(x){reg('group',x,o,'I');});o.excG.forEach(function(x){reg('group',x,o,'E');});o.incR.forEach(function(x){reg('role',x,o,'I');});o.excR.forEach(function(x){reg('role',x,o,'E');});o.incA.forEach(function(x){reg('app',x,o,'I');});o.excA.forEach(function(x){reg('app',x,o,'E');});o.incL.forEach(function(x){reg('loc',x,o,'I');});o.excL.forEach(function(x){reg('loc',x,o,'E');});});
  var KL={user:'Users',group:'Groups',role:'Roles',app:'Apps',loc:'Locations'};
  var list=Object.keys(objs).map(function(k){return objs[k];}).filter(function(e){return MXKIND==='all'||e.kind===MXKIND;});
  var order=['user','group','role','app','loc'];list.sort(function(a,b){return order.indexOf(a.kind)-order.indexOf(b.kind)||nm(a.kind,a.id).t.localeCompare(nm(b.kind,b.id).t);});
  var pol=P.slice().sort(function(a,b){return (a.state===b.state?0:(a.state==='enabled'?-1:1))||a.name.localeCompare(b.name);});
  var h='<tr><th class="rowh">Object</th>'+pol.map(function(o){return '<th class="colh"><div title="'+esc(o.name)+'">'+esc(o.name)+(o.state!=='enabled'?' ['+(o.state==='disabled'?'off':'report')+']':'')+'</div></th>';}).join('')+'<th class="colh"><div>Included in</div></th><th class="colh"><div>Excluded from</div></th></tr>';
  var last='';var rows=list.map(function(e){var n=nm(e.kind,e.id);var hd='';if(e.kind!==last){last=e.kind;hd='<tr><th class="rowh" style="background:#eef1f5;font-weight:700" colspan="'+(pol.length+3)+'">'+KL[e.kind]+'</th></tr>';}
    var ni=0,ne=0;var cells=pol.map(function(o){var v=e.m[o.i]||'';if(v.indexOf('I')>=0)ni++;if(v.indexOf('E')>=0)ne++;var c=v.indexOf('I')>=0&&v.indexOf('E')>=0?'IE':v;return c?'<td class="c-'+c+'" title="'+esc(n.t+' - '+o.name+': '+(c==='I'?'included':c==='E'?'excluded':'included and excluded'))+'">'+c+'</td>':'<td style="background:#f6f7f9"></td>';}).join('');
    return hd+'<tr><th class="rowh" title="'+esc(n.full||e.id)+'"'+(n.u?' style="font-style:italic"':'')+'>'+esc(n.t)+'</th>'+cells+'<td style="color:#000">'+ni+'</td><td style="color:#000">'+ne+'</td></tr>';}).join('');
  return '<h2>Object &times; policy matrix</h2><p class="lead">Every user, group, role, app and location the policies mention, against every policy. Green = included, red = excluded. A red row spanning many columns is an exclusion carved out of most of the estate.</p><div class="ctl"><label>Show<select id="mxsel">'+[['all','Everything'],['user','Users'],['group','Groups'],['role','Roles'],['app','Apps'],['loc','Locations']].map(function(x){return '<option value="'+x[0]+'"'+(MXKIND===x[0]?' selected':'')+'>'+x[1]+'</option>';}).join('')+'</select></label></div><div class="legend"><span><i class="c-I"></i>Included</span><span><i class="c-E"></i>Excluded</span><span><i class="c-IE"></i>Both</span></div><div class="scroll"><table class="m"><thead>'+h+'</thead><tbody>'+rows+'</tbody></table></div>';
};

T.flow=function(){
  var W=980,H=0;
  var UK=['All users','Specific users','Groups','Directory roles','Guests / external','Nobody'];
  function aks(o){return [o.allApps?'All cloud apps':(o.incA.length?'Specific apps':'User actions / context')];}
  var A_=act();var ua={},ao={},uan={},aon={};
  A_.forEach(function(o){tgtKinds(o).forEach(function(u){aks(o).forEach(function(a){var k=u+'|'+a;ua[k]=(ua[k]||0)+1;(uan[k]=uan[k]||[]).push(o.name);o.outcomes.forEach(function(oc){var oo=oc.replace(/^Auth strength:.*/,'Auth strength').replace(/^Sign-in frequency.*/,'Sign-in frequency').replace(/^Persistent browser.*/,'Persistent browser').replace(/^Defender.*/,'Defender for Cloud Apps');var k2=a+'|'+oo;ao[k2]=(ao[k2]||0)+1;(aon[k2]=aon[k2]||[]).push(o.name);});});});});
  function nodes(map,idx){var m={};Object.keys(map).forEach(function(k){var n=k.split('|')[idx];m[n]=(m[n]||0)+map[k];});return Object.keys(m).sort(function(a,b){return m[b]-m[a];}).map(function(n){return {n:n,v:m[n]};});}
  var U=nodes(ua,0),Ap=nodes(ua,1),Oc=nodes(ao,1);
  var gap=8,unit=14;
  function layout(list,x){var y=10;list.forEach(function(n){n.x=x;n.y=y;n.h=Math.max(n.v*unit,10);n.oi=0;n.ii=0;y+=n.h+gap;});return y;}
  var h1=layout(U,10),h2=layout(Ap,W/2-60),h3=layout(Oc,W-170);H=Math.max(h1,h2,h3)+10;
  var s='<svg viewBox="0 0 '+W+' '+H+'" width="100%" style="max-width:'+W+'px">';
  function find(l,n){return l.filter(function(x){return x.n===n;})[0];}
  function link(a,b,v,col,tip){var y1=a.y+a.oi+v*unit/2,y2=b.y+b.ii+v*unit/2;a.oi+=v*unit;b.ii+=v*unit;var x1=a.x+120,x2=b.x,mx=(x1+x2)/2;
    return '<path d="M'+x1+' '+y1+' C'+mx+' '+y1+' '+mx+' '+y2+' '+x2+' '+y2+'" fill="none" stroke="'+col+'" stroke-opacity=".35" stroke-width="'+Math.max(v*unit-1,2)+'"><title>'+esc(tip)+'</title></path>';}
  Object.keys(ua).sort().forEach(function(k){var p=k.split('|');s+=link(find(U,p[0]),find(Ap,p[1]),ua[k],'#1e88e5',p[0]+' -> '+p[1]+': '+uan[k].join('; '));});
  Object.keys(ao).sort().forEach(function(k){var p=k.split('|');var col=p[1]==='Block access'?'#e53935':(p[1]==='No controls'?'#9e9e9e':'#43a047');s+=link(find(Ap,p[0]),find(Oc,p[1]),ao[k],col,p[0]+' -> '+p[1]+': '+aon[k].join('; '));});
  [[U,'#1565c0',1],[Ap,'#455a64',1],[Oc,'#37474f',0]].forEach(function(g){g[0].forEach(function(n){var w=g[0]===Oc?160:120;s+='<rect x="'+n.x+'" y="'+n.y+'" width="'+(g[0]===Oc?8:8)+'" height="'+n.h+'" fill="'+g[1]+'"/>';
    var tx=g[0]===Oc?n.x+14:n.x+14;s+='<text x="'+tx+'" y="'+(n.y+Math.min(n.h/2+4,16))+'" font-size="12" fill="#222">'+esc(n.n)+' ('+n.v+')</text>';});});
  s+='</svg>';
  return '<h2>Policy flow</h2><p class="lead">Left to right: who the active policies target, which apps, and what they enforce. Band thickness is the number of policies. Hover a band to list them. A policy that targets several kinds of user, or enforces several controls, is counted once for each.</p><div class="card">'+s+'</div>';
};
T.locations=function(){
  var rows=A(D.locations).map(function(l){var inc=[],exc=[];P.forEach(function(o){if(o.incL.indexOf(l.id)>=0||(o.incL.indexOf('AllTrusted')>=0&&l.isTrusted))inc.push(o.name);if(o.excL.indexOf(l.id)>=0||(o.excL.indexOf('AllTrusted')>=0&&l.isTrusted))exc.push(o.name);});
    var ip=A(l.ipRanges).map(function(r){return r.cidrAddress;}).join(', ');var ctry=A(l.countriesAndRegions).join(', ');
    var typ=(l['@odata.type']||'').indexOf('countryNamedLocation')>=0?'Country':'IP ranges';
    return '<tr><td><b>'+esc(l.displayName)+'</b></td><td>'+typ+'</td><td>'+(l.isTrusted?'<span class="tag enabled">Trusted</span>':'<span class="tag disabled">Not trusted</span>')+'</td><td>'+esc(ip||ctry||'-')+'</td><td>'+inc.map(function(n){return '<span class="chip inc">'+esc(n)+'</span>';}).join('')+(inc.length?'':'<span class="note">unused</span>')+'</td><td>'+exc.map(function(n){return '<span class="chip exc">'+esc(n)+'</span>';}).join('')+'</td></tr>';}).join('');
  return '<h2>Named locations</h2><p class="lead">Locations and the policies that include (green) or exclude (red) them. Trusted locations also match the "All trusted locations" keyword.</p><div class="scroll"><table class="t"><thead><tr><th>Name</th><th>Type</th><th>Trust</th><th>Ranges / countries</th><th>Included by</th><th>Excluded by</th></tr></thead><tbody>'+rows+'</tbody></table></div>';
};
T.timeline=function(){
  var ds=[];P.forEach(function(o){if(o.created)ds.push(o.created.getTime());if(o.modified)ds.push(o.modified.getTime());});
  if(!ds.length)return '<h2>Timeline</h2><p class="lead">No dates in export.</p>';
  var mn=Math.min.apply(null,ds),mx=Math.max.apply(null,ds);if(mx===mn)mx=mn+864e5;var pad=(mx-mn)*0.03;mn-=pad;mx+=pad;
  var W=1000,L=250,R=20,rh=22,H=P.length*rh+50;var sc=function(t){return L+(t-mn)/(mx-mn)*(W-L-R);};
  var rowsP=P.slice().sort(function(a,b){return (a.created||0)-(b.created||0);});
  var s='<svg viewBox="0 0 '+W+' '+H+'" width="100%">';
  var y0=new Date(mn).getUTCFullYear(),y1=new Date(mx).getUTCFullYear();
  for(var y=y0;y<=y1+1;y++){var t=Date.UTC(y,0,1);if(t<mn||t>mx)continue;s+='<line x1="'+sc(t)+'" x2="'+sc(t)+'" y1="20" y2="'+(H-10)+'" stroke="#e3e6ea"/><text x="'+(sc(t)+3)+'" y="14" font-size="11" fill="#667085">'+y+'</text>';}
  var col={enabled:'#2e7d32',enabledForReportingButNotEnforced:'#ef6c00',disabled:'#757575'};
  rowsP.forEach(function(o,i){var y=30+i*rh;s+='<text x="'+(L-8)+'" y="'+(y+4)+'" font-size="11" text-anchor="end" fill="#222">'+esc(o.name.length>38?o.name.slice(0,36)+'...':o.name)+'</text>';
    if(o.created&&o.modified){s+='<line x1="'+sc(o.created)+'" x2="'+sc(o.modified)+'" y1="'+y+'" y2="'+y+'" stroke="'+col[o.state]+'" stroke-width="3" stroke-opacity=".5"/>';}
    if(o.created)s+='<circle cx="'+sc(o.created)+'" cy="'+y+'" r="4" fill="#fff" stroke="'+col[o.state]+'" stroke-width="2"><title>'+esc(o.name+' created '+fd(o.created))+'</title></circle>';
    if(o.modified)s+='<circle cx="'+sc(o.modified)+'" cy="'+y+'" r="4" fill="'+col[o.state]+'"><title>'+esc(o.name+' last modified '+fd(o.modified))+'</title></circle>';});
  s+='</svg>';
  var rec=P.slice().sort(function(a,b){return (b.modified||0)-(a.modified||0);}).slice(0,8);
  return '<h2>Timeline</h2><p class="lead">Hollow dot = created, solid dot = last modified, coloured by state. Clusters of recent changes show where the configuration is still moving.</p><div class="card">'+s+'</div><h3>Most recently modified</h3><table class="t"><tr><th>Policy</th><th>State</th><th>Modified</th><th>Created</th></tr>'+rec.map(function(o){return '<tr><td>'+esc(o.name)+'</td><td>'+stateTag(o.state)+'</td><td>'+fd(o.modified)+'</td><td>'+fd(o.created)+'</td></tr>';}).join('')+'</table>';
};
/* ---------- what-if ---------- */
var WI={user:'',groups:{},roles:{},guest:false,app:'',loc:'unk',plat:'windows',cat:'browser',ur:'none',sr:'none'};
function knownIds(kind){var m={};P.forEach(function(o){var l={user:o.incU.concat(o.excU),group:o.incG.concat(o.excG),role:o.incR.concat(o.excR),app:o.incA.concat(o.excA)}[kind];l.forEach(function(x){if(x!=='All'&&x!=='None'&&x!=='GuestsOrExternalUsers'&&x!=='Office365'&&x!=='MicrosoftAdminPortals')m[x]=1;});});return Object.keys(m).sort(function(a,b){return nm(kind,a).t.localeCompare(nm(kind,b).t);});}
function wiUser(o){
  function inSet(ids,sel){return ids.some(function(x){return sel(x);});}
  var isU=function(x){return WI.user&&x===WI.user;},isG=function(x){return WI.groups[x];},isR=function(x){return WI.roles[x];};
  var gst=WI.guest;
  var inc=o.allUsers||inSet(o.incU,isU)||inSet(o.incG,isG)||inSet(o.incR,isR)||(gst&&(o.incGuest.length>0||o.incU.indexOf('GuestsOrExternalUsers')>=0));
  var exc=inSet(o.excU,isU)||inSet(o.excG,isG)||inSet(o.excR,isR)||(gst&&o.excGuest.length>0);
  return {inc:inc,exc:exc};
}
function wiApp(o){
  var a=WI.app,inc,exc;
  if(a.indexOf('act:')===0){inc=o.acts.indexOf(a.slice(4))>=0;exc=false;}
  else{inc=o.allApps||o.incA.indexOf(a)>=0||(O365.indexOf(a)>=0&&o.incA.indexOf('Office365')>=0);exc=o.excA.indexOf(a)>=0||(O365.indexOf(a)>=0&&o.excA.indexOf('Office365')>=0);}
  return inc&&!exc;
}
function wiEval(){
  var res=[];
  P.forEach(function(o){if(o.state==='disabled')return;
    var w=wiUser(o),why=[];var ok=true;
    if(!w.inc){ok=false;why.push('user not in scope');}else if(w.exc){ok=false;why.push('user excluded');}
    if(ok&&!wiApp(o)){ok=false;why.push('app not in scope');}
    if(ok&&!mLoc(o,WI.loc)){ok=false;why.push('location condition not met');}
    if(ok&&!mPlat(o,WI.plat)){ok=false;why.push('platform condition not met');}
    if(ok&&!mCat(o,WI.cat)){ok=false;why.push('client app type not met');}
    if(ok&&!mUR(o,WI.ur)){ok=false;why.push('user risk not met');}
    if(ok&&!mSR(o,WI.sr)){ok=false;why.push('sign-in risk not met');}
    res.push({o:o,ok:ok,why:why.join(', ')});});
  return res;
}
function sel(id,opts,val){return '<select id="'+id+'">'+opts.map(function(x){return '<option value="'+esc(x[0])+'"'+(x[0]===val?' selected':'')+'>'+esc(x[1])+'</option>';}).join('')+'</select>';}
T.whatif=function(){
  if(!WI.app){var ap=knownIds('app');WI.app=ap.length?ap[0]:'other';}
  var users=[['','Any other user (not named in any policy)']].concat(knownIds('user').map(function(x){return [x,nm('user',x).t];}));
  var apps=[['other','Other app (not named in any policy)']].concat(knownIds('app').map(function(x){return [x,nm('app',x).t];})).concat([['act:urn:user:registersecurityinfo','Action: register security info'],['act:urn:user:registerdevice','Action: register or join device']]);
  var locs=locUni().map(function(x){return [x,locName(x)];});
  var gs=knownIds('group').map(function(x){return '<label style="flex-direction:row;align-items:center;gap:5px;color:#222"><input type="checkbox" data-g="'+x+'"'+(WI.groups[x]?' checked':'')+'> '+esc(nm('group',x).t)+'</label>';}).join('');
  var rs=knownIds('role').map(function(x){return '<label style="flex-direction:row;align-items:center;gap:5px;color:#222"><input type="checkbox" data-r="'+x+'"'+(WI.roles[x]?' checked':'')+'> '+esc(nm('role',x).t)+'</label>';}).join('');
  var R=wiEval(),en=R.filter(function(r){return r.ok&&r.o.state==='enabled';}),ro=R.filter(function(r){return r.ok&&r.o.state!=='enabled';});
  var blocked=en.some(function(r){return r.o.block;});
  var need=[];en.forEach(function(r){if(!r.o.block)r.o.grant.forEach(function(g){if(need.indexOf(g)<0)need.push(g);});});
  var verdict=en.length===0?'<div class="card res-ok"><b>No enforced policy applies.</b> This sign-in would not be challenged by Conditional Access.</div>':(blocked?'<div class="card res-block"><b>Blocked</b> by: '+esc(en.filter(function(r){return r.o.block;}).map(function(r){return r.o.name;}).join('; '))+'</div>':'<div class="card res-ok"><b>Allowed, with:</b> '+esc(need.join(' + ')||'session controls only')+'</div>');
  function li(r,ex){return '<tr><td>'+esc(r.o.name)+'</td><td>'+stateTag(r.o.state)+'</td><td>'+esc(r.o.outcomes.join('; '))+'</td>'+(ex?'<td class="note">'+esc(r.why)+'</td>':'')+'</tr>';}
  return '<h2>What-if simulator</h2><p class="lead">Pick a sign-in scenario to see which policies would apply. Group and role membership cannot be read from the export, so tick the ones the user belongs to. This is an approximation of Entra What If: it ignores device state, filters and authentication context.</p>'+
  '<div class="card"><div class="ctl"><label>User'+sel('wi_user',users,WI.user)+'</label><label>App'+sel('wi_app',apps,WI.app)+'</label><label>Location'+sel('wi_loc',locs,WI.loc)+'</label><label>Platform'+sel('wi_plat',PLAT.map(function(x){return [x,x];}),WI.plat)+'</label><label>Client app'+sel('wi_cat',CATS.map(function(x){return [x,x];}),WI.cat)+'</label><label>User risk'+sel('wi_ur',RISK.map(function(x){return [x,x];}),WI.ur)+'</label><label>Sign-in risk'+sel('wi_sr',RISK.map(function(x){return [x,x];}),WI.sr)+'</label><label style="flex-direction:row;align-items:center;gap:5px;color:#222"><input type="checkbox" id="wi_guest"'+(WI.guest?' checked':'')+'> Guest / external user</label></div>'+
  '<div class="ctl"><div><div class="note">Member of groups</div><div style="display:flex;flex-wrap:wrap;gap:4px 14px">'+gs+'</div></div><div><div class="note">Holds roles</div><div style="display:flex;flex-wrap:wrap;gap:4px 14px">'+rs+'</div></div></div></div>'+
  '<h3>Result</h3>'+verdict+'<h3>Enforced policies that apply ('+en.length+')</h3><table class="t"><tr><th>Policy</th><th>State</th><th>Controls</th></tr>'+(en.map(function(r){return li(r);}).join('')||'<tr><td colspan="3" class="note">None</td></tr>')+'</table>'+
  '<h3>Report-only policies that would apply ('+ro.length+')</h3><table class="t"><tr><th>Policy</th><th>State</th><th>Controls</th></tr>'+(ro.map(function(r){return li(r);}).join('')||'<tr><td colspan="3" class="note">None</td></tr>')+'</table>'+
  '<h3>Policies that do not apply</h3><table class="t"><tr><th>Policy</th><th>State</th><th>Controls</th><th>Why not</th></tr>'+R.filter(function(r){return !r.ok;}).map(function(r){return li(r,1);}).join('')+'</table>';
};
T.policies=function(){
  var q=(window.__q||'').toLowerCase();
  var L=P.filter(function(o){return !q||o.name.toLowerCase().indexOf(q)>=0;}).sort(function(a,b){return (a.state===b.state?0:(a.state==='enabled'?-1:1))||a.name.localeCompare(b.name);});
  function row(l,v){return '<tr><td style="width:170px;color:#667085">'+l+'</td><td>'+v+'</td></tr>';}
  return '<h2>Policies</h2><p class="lead">Each policy in plain language, with the resolved objects and the raw JSON.</p><div class="ctl"><label>Filter by name<input type="text" id="pq" value="'+esc(window.__q||'')+'"></label></div>'+L.map(function(o){
    var body='<div class="sentence">'+sentence(o)+'</div><table class="t">'+
    row('Include users',chips(o.incU.filter(function(x){return x!=='None';}),'user','inc')+chips(o.incGuest.map(function(x){return 'Guests: '+x;}),'x','inc'))+
    row('Include groups / roles',chips(o.incG,'group','inc')+chips(o.incR,'role','inc'))+
    row('Exclude users',chips(o.excU,'user','exc')+chips(o.excGuest.map(function(x){return 'External: '+x;}),'x','exc'))+
    row('Exclude groups / roles',chips(o.excG,'group','exc')+chips(o.excR,'role','exc'))+
    row('Apps',chips(o.incA,'app','inc')+chips(o.acts,'x','inc')+(o.excA.length?'<br>Excluded: '+chips(o.excA,'app','exc'):''))+
    row('Locations',chips(o.incL,'loc','inc')+(o.excL.length?'<br>Excluded: '+chips(o.excL,'loc','exc'):''))+
    row('Platforms / clients',esc((o.incP.join(', ')||'any')+' / '+(o.cat.join(', ')||'any')))+
    row('Risk',esc('user: '+(o.ur.join(', ')||'-')+'; sign-in: '+(o.sr.join(', ')||'-')))+
    row('Grant',esc(o.grant.join(o.op==='AND'?' AND ':' OR ')||'-'))+row('Session',esc(o.ses.join('; ')||'-'))+row('Created / modified',fd(o.created)+' / '+fd(o.modified))+row('Id','<code>'+esc(o.id)+'</code>')+'</table>'+
    '<details><summary class="note" style="cursor:pointer;margin-top:8px">Raw JSON</summary><pre>'+esc(JSON.stringify(o.p,null,2))+'</pre></details>';
    return '<details class="pol"><summary>'+stateTag(o.state)+' <b>'+esc(o.name)+'</b> <span class="note">&mdash; '+esc(o.outcomes.join('; '))+'</span></summary><div class="body">'+body+'</div></details>';}).join('');
};
/* ---------- shell ---------- */
var TABS=[['overview','Overview'],['insights','Insights'],['fingerprint','Fingerprint'],['overlap','Overlap'],['matrix','Objects'],['flow','Flow'],['locations','Locations'],['timeline','Timeline'],['whatif','What-if'],['policies','Policies']];
var CUR='overview';
function render(){
  var nav=TABS.map(function(t){return '<button data-t="'+t[0]+'" class="'+(t[0]===CUR?'on':'')+'">'+t[1]+'</button>';}).join('');
  $('nav').innerHTML=nav;$('main').innerHTML=T[CUR]();bind();
}
function bind(){
  var q=function(s){return document.querySelectorAll(s);};
  Array.prototype.forEach.call(q('#nav button'),function(b){b.onclick=function(){CUR=b.getAttribute('data-t');render();window.scrollTo(0,0);};});
  if($('ovsel'))$('ovsel').onchange=function(){OVSTATE=this.value;render();};
  if($('mxsel'))$('mxsel').onchange=function(){MXKIND=this.value;render();};
  if($('pq'))$('pq').oninput=function(){window.__q=this.value;var v=this.value;render();var e=$('pq');e.focus();e.setSelectionRange(v.length,v.length);};
  Array.prototype.forEach.call(q('td[data-a]'),function(td){td.onclick=function(){$('pairbox').innerHTML=pairDetail(P[+td.getAttribute('data-a')],P[+td.getAttribute('data-b')]);};});
  [['wi_user','user'],['wi_app','app'],['wi_loc','loc'],['wi_plat','plat'],['wi_cat','cat'],['wi_ur','ur'],['wi_sr','sr']].forEach(function(p){if($(p[0]))$(p[0]).onchange=function(){WI[p[1]]=this.value;render();};});
  if($('wi_guest'))$('wi_guest').onchange=function(){WI.guest=this.checked;render();};
  Array.prototype.forEach.call(q('input[data-g]'),function(c){c.onchange=function(){WI.groups[c.getAttribute('data-g')]=c.checked;render();};});
  Array.prototype.forEach.call(q('input[data-r]'),function(c){c.onchange=function(){WI.roles[c.getAttribute('data-r')]=c.checked;render();};});
}
document.getElementById('gen').textContent='Generated '+fd(NOW)+' | '+P.length+' policies | '+(D.tenantId?'Tenant ID '+D.tenantId:'');
render();

</script></body></html>
'@

$html = $template.Replace('/*__DATA__*/null', $json).Replace('__TITLE__', $title)
Save-Text 'ConditionalAccessReport.html' $html

Write-Host "Done. Output: $OutputPath"
Write-Host "Open: $(Join-Path $OutputPath 'ConditionalAccessReport.html')"
