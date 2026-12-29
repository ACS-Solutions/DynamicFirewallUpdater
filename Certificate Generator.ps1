<#
.SYNOPSIS
	Creates a self-signed certificate for Dynamic Firewall Updater's app registration, and exports its public part to
	upload to the app registration (Certificates & secrets).

.PARAMETER LocalMachine
	Create it in the machine store (Cert:\LocalMachine\My) with a private key that can't be exported: the right place
	for the Windows service, which can't see your own store. Needs an elevated PowerShell. "DynamicFirewallUpdater
	install" then lets the service account read the key. Without it, the certificate goes in your own store
	(Cert:\CurrentUser\My) with an exportable key, as before; install offers to move it to the machine store.

.PARAMETER Name
	The certificate's subject (CN) and the exported file's name.

.PARAMETER Years
	How long it's valid.
#>
param(
	[switch] $LocalMachine,
	[string] $Name = "Dynamic Firewall Updater",
	[int] $Years = 2
)

$ErrorActionPreference = 'Stop'

if( $LocalMachine ) {
	$isAdmin = ( [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent() ).IsInRole( [Security.Principal.WindowsBuiltInRole]::Administrator )
	if( -not $isAdmin ) { throw "-LocalMachine needs an elevated PowerShell (Run as administrator)." }
	$store = "Cert:\LocalMachine\My"
	$exportPolicy = "NonExportable"
} else {
	$store = "Cert:\CurrentUser\My"
	$exportPolicy = "Exportable"
}

$cert = New-SelfSignedCertificate -Subject "CN=$Name" -CertStoreLocation $store -KeyExportPolicy $exportPolicy `
	-KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter ( Get-Date ).AddYears( $Years )

$desktop = [Environment]::GetFolderPath( "Desktop" )
$file = Join-Path $desktop "$Name.cer"
Export-Certificate -Cert $cert -FilePath $file | Out-Null

Write-Host "Created in $store, valid until $($cert.NotAfter.ToString( 'd MMM yyyy' ))."
Write-Host "  Thumbprint (CertificateThumbprint in the settings): $($cert.Thumbprint)"
Write-Host "  Public certificate to upload to the app registration: $file"
