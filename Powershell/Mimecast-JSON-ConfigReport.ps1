<#
.SYNOPSIS
    Converts a Mimecast Configuration Analysis JSON export into a self-contained HTML report.

.DESCRIPTION
    Reads the JSON exported from Account | Configuration Analysis (an array of policy objects,
    each with a findings array) and builds a single offline HTML file containing:
      - severity totals
      - policy overview with risk rating and severity mix
      - themes (keyword-based grouping, an aid to review rather than a Mimecast rating)
      - priority fixes (Critical and High)
      - all findings by policy, with severity filter, search and expand/collapse
    No internet access, modules or external assets are needed. Works in Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER InputPath
    Path to the Configuration Analysis JSON file.

.PARAMETER OutputPath
    Path for the HTML report. Defaults to <input name>-report.html next to the input file.

.PARAMETER Title
    Report title.

.PARAMETER ExportCsv
    Also writes a flat CSV of all findings next to the HTML report.

.PARAMETER Open
    Opens the report in the default browser when finished.

.EXAMPLE
    .\New-MimecastConfigReport.ps1 -InputPath .\configuration-analysis-report.json -ExportCsv -Open
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$InputPath,
    [string]$OutputPath,
    [string]$Title = 'Mimecast Configuration Analysis Report',
    [switch]$ExportCsv,
    [switch]$Open
)

$ErrorActionPreference = 'Stop'

# ---------- helpers ----------
function ConvertTo-HtmlText([object]$s) {
    if ($null -eq $s) { return '' }
    return [System.Net.WebUtility]::HtmlEncode(([string]$s).Trim())
}

function Get-SevClass([string]$sev) {
    switch -Regex ($sev) {
        '^critical' { return 'critical' }
        '^high'     { return 'high' }
        '^medium'   { return 'medium' }
        '^low'      { return 'low' }
        default     { return 'info' }
    }
}

function Get-Theme([string]$text) {
    # Heuristic keyword grouping of the exported issue/recommendation text.
    if ($text -match 'notification|notify')                              { return 'Missing notifications' }
    if ($text -match 'action is None|only tagged|tag-only|not held|monitor') { return 'Detection without enforcement' }
    if ($text -match 'sensitiv|threshold|aggressive|relax')              { return 'Relaxed sensitivity' }
    return 'Coverage and other'
}

$sevOrder = @('Critical', 'High', 'Medium', 'Low')
$rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }

# ---------- load ----------
if (-not (Test-Path -LiteralPath $InputPath)) { throw "Input file not found: $InputPath" }
$InputPath = (Resolve-Path -LiteralPath $InputPath).Path

$raw  = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8
$data = $raw | ConvertFrom-Json
$policies = @($data | ForEach-Object { $_ })   # normalises 5.1 / 7 array handling

if ($policies.Count -eq 0 -or -not ($policies[0].PSObject.Properties.Name -contains 'policyName')) {
    throw 'Unexpected JSON shape: expected an array of policy objects with policyName and findings.'
}

if (-not $OutputPath) {
    $OutputPath = Join-Path (Split-Path -Parent $InputPath) (([System.IO.Path]::GetFileNameWithoutExtension($InputPath)) + '-report.html')
}
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

# ---------- flatten findings ----------
$all = New-Object System.Collections.Generic.List[object]
$idx = 0
foreach ($p in $policies) {
    $idx++
    foreach ($f in @($p.findings)) {
        if ($null -eq $f) { continue }
        $scope = ''
        if ($f.affectedConfiguration) {
            $scope = (($f.affectedConfiguration.PSObject.Properties | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Value }) -join '; ')
        }
        $sev = [string]$f.severity
        $r = 4; if ($rank.ContainsKey($sev)) { $r = $rank[$sev] }
        $all.Add([pscustomobject]@{
            PolicyIndex    = $idx
            Policy         = [string]$p.policyName
            PolicyType     = [string]$p.policyType
            Severity       = $sev
            Rank           = $r
            Title          = [string]$f.title
            Issue          = [string]$f.issue
            Impact         = [string]$f.impact
            Recommendation = [string]$f.recommendation
            AffectedScope  = $scope
            Theme          = Get-Theme ("$($f.issue) $($f.recommendation)")
        })
    }
}

function Count-Sev($items, [string]$sev) { @($items | Where-Object { $_.Severity -eq $sev }).Count }
$total = $all.Count

# ---------- styles and script ----------
$css = @'
:root{--bg:#f5f6f8;--card:#fff;--ink:#17203a;--mut:#5b6580;--line:#dfe3ec;--acc:#1f3b8f;--crit:#a4161a;--high:#d9480f;--med:#a16207;--low:#2563a8;--info:#4b5563}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:0 20px 60px}
header.hero{background:var(--acc);color:#fff;padding:40px 0 34px}header.hero .wrap{padding-bottom:0}
.eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:12px;opacity:.8}
h1{font-size:30px;line-height:1.2;margin:8px 0 10px}.lead{max-width:780px;opacity:.92;margin:0}
nav{position:sticky;top:0;background:rgba(255,255,255,.96);border-bottom:1px solid var(--line);z-index:5}
nav .wrap{display:flex;gap:18px;padding:10px 20px;overflow-x:auto}nav a{color:var(--ink);text-decoration:none;font-size:14px;white-space:nowrap}nav a:hover{color:var(--acc)}
section.blk{margin-top:34px}h2{font-size:22px;margin:0 0 6px}.desc{color:var(--mut);margin:0 0 14px}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-top:-24px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;border-top:4px solid var(--info)}
.kpi .v{font-size:32px;font-weight:700}.kpi .l{color:var(--mut);font-size:13px}
.kpi.critical{border-top-color:var(--crit)}.kpi.high{border-top-color:var(--high)}.kpi.medium{border-top-color:var(--med)}.kpi.low{border-top-color:var(--low)}.kpi.total{border-top-color:var(--acc)}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;color:#fff;white-space:nowrap;background:var(--info)}
.badge.critical{background:var(--crit)}.badge.high{background:var(--high)}.badge.medium{background:var(--med)}.badge.low{background:var(--low)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}
th{background:#eef0f6;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}tr:last-child td{border-bottom:0}td.num{text-align:right;width:60px}
a{color:var(--acc)}.sub{color:var(--mut);font-size:12px}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#eef0f6;min-width:140px}
.seg.critical{background:var(--crit)}.seg.high{background:var(--high)}.seg.medium{background:var(--med)}.seg.low{background:var(--low)}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.card .big{font-size:30px;font-weight:700;color:var(--acc)}.card h4{margin:2px 0 8px}.card .badge{margin:0 3px 3px 0}
.tools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px}
button{font:inherit;font-size:13px;border:1px solid var(--line);background:#fff;color:var(--ink);padding:6px 12px;border-radius:99px;cursor:pointer}
button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
input[type=search]{font:inherit;font-size:14px;padding:7px 12px;border:1px solid var(--line);border-radius:8px;min-width:220px;margin-left:auto}
.policy{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-bottom:16px}
.phead{display:flex;gap:12px;align-items:center}.phead h3{margin:0;font-size:18px}.psum{color:var(--mut);margin:4px 0 10px;font-size:14px}
details.finding{border-top:1px solid var(--line)}
details.finding summary{cursor:pointer;display:grid;grid-template-columns:78px 1fr;gap:4px 12px;padding:10px 0;list-style:none}
details.finding summary::-webkit-details-marker{display:none}.ft{font-weight:600}.fi{grid-column:2;color:var(--mut);font-size:14px}
.fbody{padding:0 0 14px 90px}.fbody h4{margin:10px 0 2px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}.fbody p{margin:0;white-space:pre-line}
.chip{display:inline-block;font-size:12px;border:1px solid #c9d3f3;background:#e8edfb;border-radius:6px;padding:1px 8px}
.hidden{display:none!important}.empty{color:var(--mut);padding:12px}
.note{background:#fff8e6;border:1px solid #f0d98c;border-radius:10px;padding:12px 16px;font-size:14px}
footer{margin-top:40px;color:var(--mut);font-size:12.5px}
@media(max-width:800px){.kpis{grid-template-columns:repeat(2,1fr)}.cards{grid-template-columns:1fr 1fr}.fbody{padding-left:0}details.finding summary{grid-template-columns:1fr}.fi{grid-column:1}input[type=search]{margin-left:0;width:100%}}
@media print{nav,.tools{display:none}body{background:#fff}.kpis{margin-top:10px}details.finding .fbody{display:block}}
'@

$js = @'
(function(){
  var sev='all', q='';
  var btns=document.querySelectorAll('[data-filter]');
  var items=document.querySelectorAll('details.finding');
  var box=document.getElementById('q');
  function apply(){
    var shown=0;
    items.forEach(function(d){
      var ok=(sev==='all'||d.getAttribute('data-sev')===sev)&&(!q||d.getAttribute('data-text').indexOf(q)>-1);
      d.classList.toggle('hidden',!ok); if(ok)shown++;
    });
    document.querySelectorAll('.policy').forEach(function(p){
      p.classList.toggle('hidden',p.querySelectorAll('details.finding:not(.hidden)').length===0);
    });
    document.getElementById('none').classList.toggle('hidden',shown>0);
  }
  btns.forEach(function(b){b.addEventListener('click',function(){
    sev=b.getAttribute('data-filter');
    btns.forEach(function(x){x.classList.toggle('on',x===b)});apply();});});
  box.addEventListener('input',function(){q=box.value.toLowerCase();apply();});
  document.getElementById('expand').addEventListener('click',function(){items.forEach(function(d){d.open=true})});
  document.getElementById('collapse').addEventListener('click',function(){items.forEach(function(d){d.open=false})});
})();
'@

# ---------- build HTML ----------
$sb = New-Object System.Text.StringBuilder
function Add([string]$s) { [void]$sb.AppendLine($s) }

$cCrit = Count-Sev $all 'Critical'; $cHigh = Count-Sev $all 'High'
$cMed  = Count-Sev $all 'Medium';   $cLow  = Count-Sev $all 'Low'
$withFindings = @($policies | Where-Object { @($_.findings).Count -gt 0 }).Count
$clean = @($policies | Where-Object { @($_.findings).Count -eq 0 } | ForEach-Object { $_.policyName })
$cleanText = ''
if ($clean.Count -gt 0) { $cleanText = ' No findings were returned for ' + (($clean | ForEach-Object { ConvertTo-HtmlText $_ }) -join ', ') + '.' }

Add '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
Add "<title>$(ConvertTo-HtmlText $Title)</title><style>$css</style></head><body>"
Add "<header class=""hero""><div class=""wrap""><div class=""eyebrow"">Mimecast Configuration Analysis | Offline review</div><h1>$(ConvertTo-HtmlText $Title)</h1><p class=""lead"">$total findings across $withFindings of $($policies.Count) policy areas. $cCrit critical and $cHigh high findings need attention first.$cleanText</p></div></header>"
Add '<nav><div class="wrap"><a href="#summary">Summary</a><a href="#policies">Policy overview</a><a href="#themes">Themes</a><a href="#priority">Priority fixes</a><a href="#details">All findings</a><a href="#notes">Notes</a></div></nav>'
Add '<div class="wrap">'

# KPIs
Add ('<div class="kpis"><div class="kpi total"><div class="v">{0}</div><div class="l">Total findings</div></div>' -f $total)
Add ('<div class="kpi critical"><div class="v">{0}</div><div class="l">Critical</div></div><div class="kpi high"><div class="v">{1}</div><div class="l">High</div></div>' -f $cCrit, $cHigh)
Add ('<div class="kpi medium"><div class="v">{0}</div><div class="l">Medium</div></div><div class="kpi low"><div class="v">{1}</div><div class="l">Low</div></div></div>' -f $cMed, $cLow)

# Summary
$worst = @($policies | Where-Object { $_.overallRisk -match '^Critical' } | ForEach-Object { ConvertTo-HtmlText $_.policyName })
$worstText = 'No policy is rated Critical Risk.'
if ($worst.Count -gt 0) { $worstText = 'Policies rated Critical Risk: ' + ($worst -join ', ') + '.' }
Add "<section class=""blk"" id=""summary""><h2>What the analysis says</h2><p class=""desc"">$worstText</p></section>"

# Policy overview
Add '<section class="blk" id="policies"><h2>Policy overview</h2><p class="desc">Ordered as exported. Select a policy name to jump to its findings.</p>'
Add '<table><thead><tr><th>Policy</th><th>Overall risk</th><th>Findings</th><th>Severity mix</th></tr></thead><tbody>'
$idx = 0
foreach ($p in $policies) {
    $idx++
    $mine = @($all | Where-Object { $_.PolicyIndex -eq $idx })
    $segs = ''
    foreach ($s in $sevOrder) {
        $n = Count-Sev $mine $s
        if ($n -gt 0) { $segs += "<span class=""seg $($s.ToLower())"" style=""flex:$n"" title=""${s}: $n""></span>" }
    }
    if (-not $segs) { $segs = '<span class="sub">None</span>' }
    $rc = Get-SevClass ([string]$p.overallRisk)
    Add "<tr><td><a href=""#p$idx"">$(ConvertTo-HtmlText $p.policyName)</a><div class=""sub"">Policy type $(ConvertTo-HtmlText $p.policyType)</div></td><td><span class=""badge $rc"">$(ConvertTo-HtmlText $p.overallRisk)</span></td><td class=""num"">$($mine.Count)</td><td><div class=""bar"">$segs</div></td></tr>"
}
Add '</tbody></table></section>'

# Themes
Add '<section class="blk" id="themes"><h2>Themes</h2><p class="desc">Findings grouped by keywords in the issue text. This grouping is an aid for review, not a Mimecast rating.</p><div class="cards">'
$themes = $all | Group-Object Theme | Sort-Object Count -Descending
foreach ($t in $themes) {
    $badges = ''
    foreach ($pg in ($t.Group | Group-Object Policy)) { $badges += "<span class=""chip"">$(ConvertTo-HtmlText $pg.Name): $($pg.Count)</span> " }
    Add "<div class=""card""><div class=""big"">$($t.Count)</div><h4>$(ConvertTo-HtmlText $t.Name)</h4>$badges</div>"
}
Add '</div></section>'

# Priority fixes
$prio = @($all | Where-Object { $_.Rank -le 1 } | Sort-Object Rank, PolicyIndex)
Add '<section class="blk" id="priority"><h2>Priority fixes</h2><p class="desc">All Critical and High findings, most severe first.</p>'
Add '<table><thead><tr><th>Severity</th><th>Policy</th><th>Definition</th><th>Recommendation</th></tr></thead><tbody>'
foreach ($f in $prio) {
    Add "<tr><td><span class=""badge $(Get-SevClass $f.Severity)"">$(ConvertTo-HtmlText $f.Severity)</span></td><td>$(ConvertTo-HtmlText $f.Policy)</td><td>$(ConvertTo-HtmlText $f.Title)</td><td>$(ConvertTo-HtmlText $f.Recommendation)</td></tr>"
}
if ($prio.Count -eq 0) { Add '<tr><td colspan="4" class="empty">No Critical or High findings.</td></tr>' }
Add '</tbody></table></section>'

# Details
Add '<section class="blk" id="details"><h2>All findings by policy</h2><p class="desc">Select a finding to see impact, recommendation and affected scope.</p>'
Add '<div class="tools">'
Add ('<button class="on" data-filter="all">All ({0})</button>' -f $total)
foreach ($s in $sevOrder) { Add ('<button data-filter="{0}">{1} ({2})</button>' -f $s.ToLower(), $s, (Count-Sev $all $s)) }
Add '<button id="expand">Expand all</button><button id="collapse">Collapse all</button><input type="search" id="q" placeholder="Search findings"></div>'
$idx = 0
foreach ($p in $policies) {
    $idx++
    $mine = @($all | Where-Object { $_.PolicyIndex -eq $idx } | Sort-Object Rank)
    $rc = Get-SevClass ([string]$p.overallRisk)
    Add "<div class=""policy"" id=""p$idx""><div class=""phead""><h3>$(ConvertTo-HtmlText $p.policyName)</h3><span class=""badge $rc"">$(ConvertTo-HtmlText $p.overallRisk)</span></div><p class=""psum"">$(ConvertTo-HtmlText $p.summary)</p>"
    if ($mine.Count -eq 0) { Add '<div class="empty">No findings for this policy.</div>' }
    foreach ($f in $mine) {
        $sc = Get-SevClass $f.Severity
        $text = (ConvertTo-HtmlText ("$($f.Policy) $($f.Title) $($f.Issue) $($f.Impact) $($f.Recommendation) $($f.AffectedScope)")).ToLower()
        Add "<details class=""finding"" data-sev=""$sc"" data-text=""$text""><summary><span><span class=""badge $sc"">$(ConvertTo-HtmlText $f.Severity)</span></span><span class=""ft"">$(ConvertTo-HtmlText $f.Title)</span><span class=""fi"">$(ConvertTo-HtmlText $f.Issue)</span></summary>"
        Add "<div class=""fbody""><h4>Impact</h4><p>$(ConvertTo-HtmlText $f.Impact)</p><h4>Recommendation</h4><p>$(ConvertTo-HtmlText $f.Recommendation)</p>"
        if ($f.AffectedScope) { Add "<h4>Affected scope</h4><p>$(ConvertTo-HtmlText $f.AffectedScope)</p>" }
        Add "<h4>Theme</h4><p>$(ConvertTo-HtmlText $f.Theme)</p></div></details>"
    }
    Add '</div>'
}
Add '<div id="none" class="empty hidden">No findings match the current filter.</div></section>'

# Notes
Add "<section class=""blk"" id=""notes""><h2>Notes</h2><div class=""note"">Severity ratings, issue, impact and recommendation text come directly from the Mimecast export. Themes are keyword-based groupings added by this script. The report reflects the JSON file only and does not confirm live settings or whether findings have since been fixed.</div>"
Add "<footer>Source: $(ConvertTo-HtmlText ([System.IO.Path]::GetFileName($InputPath))) | Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</footer></section>"
Add '</div>'
Add "<script>$js</script></body></html>"

# ---------- write ----------
$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
[System.IO.File]::WriteAllText($OutputPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
Write-Host "HTML report: $OutputPath"

if ($ExportCsv) {
    $csvPath = [System.IO.Path]::ChangeExtension($OutputPath, '.csv')
    $all | Select-Object Policy, PolicyType, Severity, Title, Issue, Impact, Recommendation, AffectedScope, Theme |
        Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV export:  $csvPath"
}

Write-Host ("Findings: {0} total | Critical {1} | High {2} | Medium {3} | Low {4}" -f $total, $cCrit, $cHigh, $cMed, $cLow)
if ($Open) { Invoke-Item -LiteralPath $OutputPath }
