#JS with AI
#Requires -RunAsAdministrator
# https://github.com/jselinger/General-Scripts/blob/main/Powershell/Update-VMwareToolsFromWeb.ps1

<#
.SYNOPSIS
  Compares installed VMware Tools with the latest build on packages.vmware.com
  and optionally downloads + silently upgrades it.
.EXAMPLE
  .\Update-VMwareToolsFromWeb.ps1                      # check only
  .\Update-VMwareToolsFromWeb.ps1 -Upgrade -WhatIf     # preview
  .\Update-VMwareToolsFromWeb.ps1 -Upgrade             # upgrade, suppress reboot
  .\Update-VMwareToolsFromWeb.ps1 -Upgrade -Reboot     # upgrade, allow reboot
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$IndexUrl     = 'https://packages.vmware.com/tools/esx/latest/windows/x64/',
    [string]$DownloadPath = $env:TEMP,
    [switch]$Upgrade,
    [switch]$Reboot,
    [switch]$KeepInstaller
)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---------- 1. Installed version ----------
function Get-InstalledToolsVersion {
    $toolbox = Join-Path $env:ProgramFiles 'VMware\VMware Tools\VMwareToolboxCmd.exe'
    if (Test-Path $toolbox) {
        # Output looks like: 13.0.5.12345 (build-12345)
        $raw = (& $toolbox -v) -join ' '
        if ($raw -match '(\d+\.\d+\.\d+)(?:\.(\d+))?(?:\s*\(build-(\d+)\))?') {
            $build = if ($Matches[2]) { $Matches[2] } elseif ($Matches[3]) { $Matches[3] } else { '0' }
            return [version]"$($Matches[1]).$build"
        }
    }
    # Fallback: uninstall registry key
    $key = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' `
                            -ErrorAction SilentlyContinue |
           Where-Object DisplayName -eq 'VMware Tools' | Select-Object -First 1
    if ($key) { return [version]$key.DisplayVersion }
    return $null
}

# ---------- 2. Latest version from the index ----------
function Get-LatestToolsBuild {
    param([string]$Url)
    $page  = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 60
    $files = $page.Links.href |
        Where-Object { $_ -match 'VMware-tools-(\d+\.\d+\.\d+)-(\d+)-x64\.exe$' } |
        ForEach-Object {
            [void]($_ -match 'VMware-tools-(\d+\.\d+\.\d+)-(\d+)-x64\.exe$')
            [pscustomobject]@{
                Version  = [version]"$($Matches[1]).$($Matches[2])"
                FileName = [IO.Path]::GetFileName($_)
                Url      = ([Uri]::new([Uri]$Url, $_)).AbsoluteUri
            }
        }
    if (-not $files) { throw "No VMware Tools installer found at $Url" }
    $files | Sort-Object Version -Descending | Select-Object -First 1
}

$installed = Get-InstalledToolsVersion
$latest    = Get-LatestToolsBuild -Url $IndexUrl

Write-Host "Installed : $(if ($installed) { $installed } else { 'not installed' })"
Write-Host "Latest    : $($latest.Version)  ($($latest.FileName))"

if ($installed -and $installed -ge $latest.Version) {
    Write-Host "VMware Tools is up to date." -ForegroundColor Green
    return
}
Write-Host "An upgrade is available." -ForegroundColor Yellow
if (-not $Upgrade) { Write-Host "Re-run with -Upgrade to download and install."; return }

# ---------- 3. Download ----------
$installer = Join-Path $DownloadPath $latest.FileName
if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Download $($latest.FileName) and upgrade VMware Tools")) {

    Write-Host "Downloading $($latest.Url) ..."
    $ProgressPreference = 'SilentlyContinue'   # much faster downloads on PS 5.1
    Invoke-WebRequest -Uri $latest.Url -OutFile $installer -UseBasicParsing -TimeoutSec 1800

    # Basic integrity check: signature must be valid
    $sig = Get-AuthenticodeSignature $installer
    if ($sig.Status -ne 'Valid') { throw "Installer signature is $($sig.Status). Aborting." }
    Write-Host "Signature OK: $($sig.SignerCertificate.Subject)"

# ---------- 4. Install ----------
    $log       = Join-Path $env:TEMP 'vmtools_msi.log'
    $rebootArg = if ($Reboot) { 'REBOOT=R' } else { 'REBOOT=ReallySuppress' }

    # VMware bootstrapper syntax: /v"<msiexec args>" with DOUBLED quotes around paths
    $argList = '/S /v"/qn {0} /l*v ""{1}"""' -f $rebootArg, $log
    Write-Host "Running: $installer $argList"

    Remove-Item $log -Force -ErrorAction SilentlyContinue
    $before = Get-InstalledToolsVersion
	
	Stop-Service -Name VGAuthService  ## special helperstep that gets Locked preventing updates
	
    $p = Start-Process -FilePath $installer -ArgumentList $argList -Wait -PassThru

    switch ($p.ExitCode) {
        0       { Write-Host "Installer returned 0." -ForegroundColor Green }
        3010    { Write-Host "Installer returned 3010: reboot required." -ForegroundColor Yellow }
        default { Write-Warning "Installer exit code $($p.ExitCode). See $log" }
    }

    # The bootstrapper returns 0 even when it rejects its arguments, so verify the result
    $after = Get-InstalledToolsVersion
    if (-not (Test-Path $log)) {
        Write-Warning "MSI log '$log' was not created. The installer probably did not run (check the arguments)."
    }
    if ($after -and $after -ge $latest.Version) {
        Write-Host "Now installed: $after" -ForegroundColor Green
    } elseif ($p.ExitCode -eq 3010) {
        Write-Host "Installed, but the new version will show after a reboot. (Before: $before, now: $after)" -ForegroundColor Yellow
    } else {
        Write-Warning "Version unchanged ($before -> $after). Upgrade did not complete."
    }

    if (-not $KeepInstaller) { Remove-Item $installer -Force -ErrorAction SilentlyContinue }
}