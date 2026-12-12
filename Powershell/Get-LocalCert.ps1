<#
.SYNOPSIS
    Connects to a local TLS port (default 443) and reports the certificate being served.
.EXAMPLE
    .\Get-LocalCert.ps1
    .\Get-LocalCert.ps1 -ServerName app.contoso.com   # use SNI if the server hosts multiple certs
    .\Get-LocalCert.ps1 -ShowJson
	
	
# (c)2026Josh Selinger   with AI assitance

run with 
irm "https://raw.githubusercontent.com/jselinger/General-Scripts/refs/heads/main/Powershell/Get-LocalCert.ps1" | iex


#>
[CmdletBinding()]
param(
    [string]$ComputerName = 'localhost',
    [int]$Port = 443,
    [string]$ServerName,          # SNI name; defaults to ComputerName
    [int]$TimeoutMs = 5000,
    [switch]$ShowJson
)

if (-not $ServerName) { $ServerName = $ComputerName }

# --- Parse SAN straight from the ASN.1 bytes (works regardless of OS language) ---
function Get-SanEntries {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)

    $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    $dns = New-Object System.Collections.Generic.List[string]
    $ips = New-Object System.Collections.Generic.List[string]
    if (-not $ext) { return [pscustomobject]@{ DnsNames = @(); IPAddresses = @() } }

    $b = $ext.RawData
    $i = 0
    # helper: read ASN.1 length at $script:pos
    function Read-Len([byte[]]$d, [ref]$p) {
        $l = $d[$p.Value]; $p.Value++
        if ($l -lt 0x80) { return [int]$l }
        $n = $l -band 0x7F; $len = 0
        for ($k = 0; $k -lt $n; $k++) { $len = ($len -shl 8) + $d[$p.Value]; $p.Value++ }
        return [int]$len
    }

    $p = [ref]1                       # skip outer SEQUENCE tag (0x30)
    $null = Read-Len $b $p            # skip outer length
    while ($p.Value -lt $b.Length) {
        $tag = $b[$p.Value]; $p.Value++
        $len = Read-Len $b $p
        $val = $b[$p.Value..($p.Value + $len - 1)]
        $p.Value += $len
        switch ($tag) {
            0x82 { $dns.Add([System.Text.Encoding]::ASCII.GetString($val)) }          # dNSName
            0x87 { $ips.Add(([System.Net.IPAddress]::new([byte[]]$val)).ToString()) } # iPAddress
        }
    }
    [pscustomobject]@{ DnsNames = $dns.ToArray(); IPAddresses = $ips.ToArray() }
}

# --- Connect and grab the certificate ---
$tcp = New-Object System.Net.Sockets.TcpClient
try {
    $iar = $tcp.BeginConnect($ComputerName, $Port, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) {
        throw "Timed out connecting to ${ComputerName}:${Port}"
    }
    $tcp.EndConnect($iar)

    # Accept any cert so we can inspect self-signed / expired / mismatched ones
    $callback = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
    $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $callback)

    $protocols = [System.Security.Authentication.SslProtocols]::Tls12
    if ([enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains 'Tls13') {
        $protocols = $protocols -bor [System.Security.Authentication.SslProtocols]::Tls13
    }
    $ssl.AuthenticateAsClient($ServerName, $null, $protocols, $false)

    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $negotiated = $ssl.SslProtocol.ToString()
}
catch {
    Write-Error "Failed to retrieve certificate from ${ComputerName}:${Port} - $($_.Exception.Message)"
    return
}
finally {
    if ($ssl) { $ssl.Dispose() }
    $tcp.Close()
}

# --- Build the data ---
$san       = Get-SanEntries -Cert $cert
$cn        = $cert.GetNameInfo('SimpleName', $false)   # subject CN
$issuerCN  = $cert.GetNameInfo('SimpleName', $true)    # issuing CA CN
$daysLeft  = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
$status    = if ($daysLeft -lt 0) { 'EXPIRED' } elseif ($daysLeft -le 30) { 'EXPIRING SOON' } else { 'OK' }

$CertInfo = [ordered]@{
    Host            = $ComputerName
    Port            = $Port
    CommonName      = $cn
    SanDnsNames     = @($san.DnsNames)
    SanIPAddresses  = @($san.IPAddresses)
    IssuerCA        = $issuerCN
    IssuerFull      = $cert.Issuer
    SelfSigned      = ($cert.Subject -eq $cert.Issuer)
    NotBefore       = $cert.NotBefore.ToString('yyyy-MM-dd HH:mm:ss')
    NotAfter        = $cert.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')
    DaysRemaining   = $daysLeft
    Status          = $status
    Thumbprint      = $cert.Thumbprint
    SerialNumber    = $cert.SerialNumber
    TlsProtocol     = $negotiated
}

# JSON variable (use $CertJson after running the script dot-sourced: . .\Get-LocalCert.ps1)
$CertJson = $CertInfo | ConvertTo-Json -Depth 4

# --- Human-readable output ---
$color = switch ($status) { 'OK' { 'Green' } 'EXPIRING SOON' { 'Yellow' } default { 'Red' } }
$sanList = @($san.DnsNames) + @($san.IPAddresses | ForEach-Object { "$_ (IP)" })

Write-Host ""
Write-Host "=== TLS Certificate: ${ComputerName}:${Port} ===" -ForegroundColor Cyan
Write-Host ("{0,-16}: {1}" -f 'Common Name', $cn)
Write-Host ("{0,-16}: {1}" -f 'SAN Names', $(if ($sanList) { $sanList[0] } else { '(none)' }))
if ($sanList.Count -gt 1) { $sanList[1..($sanList.Count - 1)] | ForEach-Object { Write-Host ("{0,-16}  {1}" -f '', $_) } }
Write-Host ("{0,-16}: {1}{2}" -f 'Issuing CA', $issuerCN, $(if ($CertInfo.SelfSigned) { ' (self-signed)' } else { '' }))
Write-Host ("{0,-16}: {1}" -f 'Valid From', $CertInfo.NotBefore)
Write-Host ("{0,-16}: {1}" -f 'Expires', $CertInfo.NotAfter)
Write-Host ("{0,-16}: " -f 'Status') -NoNewline
Write-Host ("{0} ({1} days remaining)" -f $status, $daysLeft) -ForegroundColor $color
Write-Host ("{0,-16}: {1}" -f 'Thumbprint', $cert.Thumbprint)
Write-Host ("{0,-16}: {1}" -f 'TLS Protocol', $negotiated)
Write-Host ""

if ($ShowJson) {
    Write-Host "--- JSON ---" -ForegroundColor Cyan
    $CertJson
}