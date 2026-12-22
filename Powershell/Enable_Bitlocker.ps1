#Requires -RunAsAdministrator
$MountPoint = $env:SystemDrive   # usually C:

# --- TPM sanity check ---
$tpm = Get-Tpm
if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) {
    Write-Warning "TPM is missing or not ready (Present=$($tpm.TpmPresent), Ready=$($tpm.TpmReady)). TPM protector can't be added."
}

# --- Query current state ---
$vol        = Get-BitLockerVolume -MountPoint $MountPoint
$protectors = $vol.KeyProtector
$hasTpm     = [bool]($protectors | Where-Object KeyProtectorType -eq 'Tpm')
$hasRecPw   = [bool]($protectors | Where-Object KeyProtectorType -eq 'RecoveryPassword')

Write-Output "Volume status : $($vol.VolumeStatus)"
Write-Output "Protection    : $($vol.ProtectionStatus)"
Write-Output "Has TPM protector              : $hasTpm"
Write-Output "Has Recovery Password protector: $hasRecPw"

# --- Add missing protectors ---
if (-not $hasRecPw) {
    Write-Output "Adding Recovery Password protector..."
    Add-BitLockerKeyProtector -MountPoint $MountPoint -RecoveryPasswordProtector | Out-Null
}

if (-not $hasTpm -and $tpm.TpmPresent -and $tpm.TpmReady) {
    # Can't add TPM protector once encryption is off and no other protector exists in some states; works on encrypted or enabling volumes
    Write-Output "Adding TPM protector..."
    Add-BitLockerKeyProtector -MountPoint $MountPoint -TpmProtector | Out-Null
}

# --- Enable BitLocker if not already encrypted/encrypting ---
$vol = Get-BitLockerVolume -MountPoint $MountPoint
if ($vol.VolumeStatus -eq 'FullyDecrypted') {
    Write-Output "Enabling BitLocker..."
    if (-not ($vol.KeyProtector | Where-Object KeyProtectorType -eq 'Tpm')) {
        # Enable-BitLocker adds the TPM protector itself
        Enable-BitLocker -MountPoint $MountPoint -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector
    } else {
        Enable-BitLocker -MountPoint $MountPoint -EncryptionMethod XtsAes256 -UsedSpaceOnly
    }
}

# --- Resume protection if suspended/off ---
$vol = Get-BitLockerVolume -MountPoint $MountPoint
if ($vol.ProtectionStatus -ne 'On') {
    Write-Output "Resuming BitLocker protection..."
    Resume-BitLocker -MountPoint $MountPoint
}

# --- Optional: back up recovery key to Entra ID (uncomment) / AD ---
# $rp = (Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -First 1
# BackupToAAD-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $rp.KeyProtectorId
# Backup-BitLockerKeyProtector -MountPoint $MountPoint -KeyProtectorId $rp.KeyProtectorId   # AD DS

# --- Final status ---
Get-BitLockerVolume -MountPoint $MountPoint |
    Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionPercentage,
        @{n='Protectors';e={($_.KeyProtector.KeyProtectorType) -join ', '}}

# Show the recovery password (store it securely)
(Get-BitLockerVolume -MountPoint $MountPoint).KeyProtector |
    Where-Object KeyProtectorType -eq 'RecoveryPassword' |
    Select-Object KeyProtectorId, RecoveryPassword