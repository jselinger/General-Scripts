#irm "https://raw.githubusercontent.com/jselinger/General-Scripts/refs/heads/main/Powershell/Disable_Telemetry.ps1" | iex



#To stop and disable the DiagTrack (Connected User Experiences and Telemetry) service, run the following commands in an elevated PowerShell window (Run as Administrator)
Stop-Service -Name "DiagTrack" -Force
Set-Service -Name "DiagTrack" -StartupType Disabled

Stop-Service -Name "dmwappushservice" -Force
Set-Service -Name "dmwappushservice" -StartupType Disabled


### To set the AllowTelemetry registry policy to 0 (Security/Off), run the following commands in an elevated PowerShell window (Run as Administrator):
### Edition Limits: Setting AllowTelemetry to 0 is only honored on Windows Enterprise, Education, and Windows Server editions. 
### On Windows Pro and Home, the OS silently ignores 0 and defaults back to 1

$Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"

if (-not (Test-Path $Path)) {
    New-Item -Path $Path -Force | Out-Null
}

Set-ItemProperty -Path $Path -Name "AllowTelemetry" -Value 0 -Type DWord

Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name "AllowTelemetry"
