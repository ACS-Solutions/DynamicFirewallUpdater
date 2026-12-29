#!/usr/bin/env pwsh
#Requires -Version 7.4
<#
.SYNOPSIS
    Sets up Dynamic Firewall Updater on this machine: app registration, certificate, role, settings and service (#20).

.DESCRIPTION
    Signs you in to Azure, lets you choose tenants and SQL servers, and then:
      - makes a certificate for this machine (Windows: LocalMachine\My, private key not exportable; Linux: a PEM
        file readable only by you), valid for a year;
      - in each tenant, finds or creates this machine's app registration, "Dynamic Firewall Updater (<MACHINE>)",
        with the certificate as its only credential;
      - grants the app SQL Security Manager on the chosen servers only;
      - writes appsettings.<MACHINE>.json, keeping everything else in it, after backing it up;
      - installs (or reinstalls) the service with DynamicFirewallUpdater install.

    Run it again to add or remove servers, to renew the certificate, or with -Remove to take away everything it made.
    Your own sign-in is used only while the script runs; the service signs in with the certificate. The script never
    creates a client secret. A tenant already configured with another app or a secret isn't touched unless you choose
    it, and then only after asking.

    It writes to each tenant you choose: an app registration and role assignments. In a client's tenant, have their
    agreement first.

.PARAMETER ConfigDir
    The configuration folder. Default: the installed service's; otherwise DFU_CONFIG_DIR; otherwise
    C:\ProgramData\DynamicFirewallUpdater\config on Windows, ~/.config/dynamicfirewallupdater on Linux.

.PARAMETER ServiceName
    The service (Windows) or systemd user unit (Linux) name, passed to install as --name.

.PARAMETER ServiceAccount
    Windows only: the account the service runs as, passed to install as --account. Default: its own virtual
    account, NT SERVICE\<name>.

.PARAMETER UseDeviceAuthentication
    Sign in with a device code, for a machine without a browser.

.PARAMETER Tenant
    The tenants to set up (IDs or domains), instead of choosing from a list. With -Remove, the tenants to remove
    this machine from. Tenants this script has already set up are always included when setting up, since they share
    the certificate.

.PARAMETER RenewCertificate
    Make a new certificate now, even if the current one has more than 30 days left.

.PARAMETER Remove
    Remove this machine's role assignments and apps, its tenants from the configuration, and its certificate once
    nothing uses it. Tenants configured with another app are left alone.

.PARAMETER SkipInstall
    Write the configuration but don't run install (or uninstall). An old certificate is then kept until the
    next run, since a running service may still use it.

.PARAMETER ProgramPath
    The DynamicFirewallUpdater program. Default: the one beside this script, as published; otherwise the installed
    service's.

.EXAMPLE
    # Windows, in an elevated PowerShell 7
    & "C:\Program Files\ACS Solutions\DynamicFirewallUpdater\bin\Setup-DynamicFirewallUpdater.ps1"

.EXAMPLE
    # Linux, without a browser
    pwsh ~/.local/lib/dynamicfirewallupdater/Setup-DynamicFirewallUpdater.ps1 -UseDeviceAuthentication
#>
[CmdletBinding()]
param(
	[string] $ConfigDir,
	[string] $ServiceName,
	[string] $ServiceAccount,
	[switch] $UseDeviceAuthentication,
	[string[]] $Tenant,
	[switch] $RenewCertificate,
	[switch] $Remove,
	[switch] $SkipInstall,
	[string] $ProgramPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# The role the apps get, scoped to each chosen SQL server
$script:RoleName = 'SQL Security Manager'
# A certificate this close to expiry is renewed (the service itself warns from 30 days)
$script:RenewWithin = [timespan]::FromDays( 30 )
$script:CertificateLifetimeYears = 1
$script:ArmApiVersion = '2022-04-01'
$script:SqlApiVersion = '2021-11-01'
$script:RequiredModules = @( 'Az.Accounts', 'Az.Resources' )

#region Pure functions: no Azure, no prompts; covered by setup/tests

function ConvertTo-NormalisedThumbprint {
	<# Hex digits only, upper case, as the updater compares thumbprints. #>
	[OutputType( [string] )]
	param( [AllowNull()] [AllowEmptyString()] [string] $Thumbprint )
	if( -not $Thumbprint ) { return '' }
	( $Thumbprint -replace '[^0-9A-Fa-f]', '' ).ToUpperInvariant()
}

function Get-JsonMember {
	<# A member of a parsed JSON object, matched without regard to case, as .NET configuration does. #>
	param( [AllowNull()] $Object, [Parameter( Mandatory )] [string] $Name )
	if( $Object -isnot [System.Collections.IDictionary] ) { return $null }
	foreach( $key in @( $Object.Keys ) )
	{
		if( [string]::Equals( $key, $Name, [StringComparison]::OrdinalIgnoreCase ) )
		{
			# An array is returned item by item, as any PowerShell output is: callers wrap it in @()
			return $Object[$key]
		}
	}
	$null
}

function Set-JsonMember {
	<# Sets a member of a parsed JSON object, replacing one whose name differs only in case. #>
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Object, [Parameter( Mandatory )] [string] $Name, [AllowNull()] $Value )
	foreach( $key in @( $Object.Keys ) )
	{
		if( [string]::Equals( $key, $Name, [StringComparison]::OrdinalIgnoreCase ) )
		{
			$Object[$key] = $Value
			return
		}
	}
	$Object[$Name] = $Value
}

function Copy-Setting {
	<# A deep copy of parsed settings. #>
	[OutputType( [System.Collections.IDictionary] )]
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings )
	$Settings | ConvertTo-Json -Depth 32 | ConvertFrom-Json -AsHashtable
}

function Test-SettingsEqual {
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Left, [Parameter( Mandatory )] [System.Collections.IDictionary] $Right )
	( $Left | ConvertTo-Json -Depth 32 -Compress ) -ceq ( $Right | ConvertTo-Json -Depth 32 -Compress )
}

function Test-JsonHasComment {
	<# Whether JSON text has // or /* */ comments outside strings: rewriting the file drops them. #>
	[OutputType( [bool] )]
	param( [AllowEmptyString()] [string] $Text )
	$withoutStrings = [regex]::Replace( $Text, '"(?:[^"\\]|\\.)*"', '""' )
	$withoutStrings -match '//|/\*'
}

function Get-CertificateAction {
	<#
	What to do about this machine's certificate: Create (none usable), Renew (expires within RenewWithin, has
	expired, or renewal was asked for) or Keep.
	#>
	[OutputType( [string] )]
	param(
		[Nullable[datetime]] $NotAfter,
		[Parameter( Mandatory )] [datetime] $Now,
		[switch] $Renew,
		[timespan] $RenewWithin = $script:RenewWithin
	)
	if( $null -eq $NotAfter ) { return 'Create' }
	if( $Renew -or ( ( [datetime] $NotAfter ).ToUniversalTime() - $Now.ToUniversalTime() ) -le $RenewWithin ) { return 'Renew' }
	'Keep'
}

function ConvertFrom-SelectionText {
	<#
	The 1-based item numbers in text like "1,3-5" (spaces or commas between). $null for empty text, meaning keep
	the current selection; an empty array for "none". Throws on anything else, or a number out of 1..Count.
	#>
	param( [AllowEmptyString()] [AllowNull()] [string] $Text, [Parameter( Mandatory )] [int] $Count )
	if( [string]::IsNullOrWhiteSpace( $Text ) ) { return $null }
	if( $Text.Trim() -ieq 'none' ) { return , @() }

	$numbers = [System.Collections.Generic.SortedSet[int]]::new()
	foreach( $token in ( $Text -split '[\s,]+' | Where-Object { $_ } ) )
	{
		if( $token -match '^(\d+)(?:-(\d+))?$' )
		{
			$from = [int] $Matches[1]
			$to = if( $Matches[2] ) { [int] $Matches[2] } else { $from }
			if( $from -gt $to ) { throw "'$token' runs backwards." }
			if( $from -lt 1 -or $to -gt $Count ) { throw "'$token' isn't between 1 and $Count." }
			foreach( $n in $from..$to ) { $null = $numbers.Add( $n ) }
		}
		else
		{
			throw "'$token' isn't a number or a range like 3-5."
		}
	}
	, [int[]] @( $numbers )
}

function Test-ActionAllowed {
	<#
	Whether Azure RBAC permissions (each with actions and notActions, as the permissions API returns them) allow
	an action. Patterns use * wildcards and match without regard to case; notActions subtract only from the actions
	of their own entry, as in Azure.
	#>
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] [string] $Action, [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Permission )
	foreach( $entry in $Permission )
	{
		$actions = @( Get-JsonMember $entry 'actions' )
		$notActions = @( Get-JsonMember $entry 'notActions' )
		$allowed = $actions | Where-Object { $_ -and $Action -like $_ }
		$denied = $notActions | Where-Object { $_ -and $Action -like $_ }
		if( $allowed -and -not $denied ) { return $true }
	}
	$false
}

function Get-RoleAssignmentChange {
	<#
	The role assignments to add (scopes) and remove (assignments) so the app holds the role on exactly the desired
	scopes. Current: the app's assignments of the role, each with id and scope.
	#>
	param(
		[Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Current,
		[Parameter( Mandatory )] [AllowEmptyCollection()] [string[]] $DesiredScope
	)
	$desired = [System.Collections.Generic.HashSet[string]]::new( [StringComparer]::OrdinalIgnoreCase )
	foreach( $scope in $DesiredScope ) { $null = $desired.Add( $scope.TrimEnd( '/' ) ) }
	$have = [System.Collections.Generic.HashSet[string]]::new( [StringComparer]::OrdinalIgnoreCase )
	foreach( $assignment in $Current ) { $null = $have.Add( ( [string] $assignment.Scope ).TrimEnd( '/' ) ) }

	[pscustomobject]@{
		Add    = @( $desired | Where-Object { -not $have.Contains( $_ ) } )
		Remove = @( $Current | Where-Object { -not $desired.Contains( ( [string] $_.Scope ).TrimEnd( '/' ) ) } )
	}
}

function Test-KeyCredentialMatch {
	<#
	Whether an app's key credential is this certificate. Entra ID keeps the thumbprint as the credential's custom
	key identifier (its bytes; some tools store the hex text instead). Without one, the credential's end date is
	compared with the certificate's expiry, which is what the script sets it to.
	#>
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] $AppKey, [Parameter( Mandatory )] [string] $Thumbprint, [Nullable[datetime]] $NotAfter )
	$want = ConvertTo-NormalisedThumbprint $Thumbprint
	$identifier = $AppKey.CustomKeyIdentifier
	if( $identifier )
	{
		if( $identifier -is [byte[]] )
		{
			if( [Convert]::ToHexString( $identifier ) -eq $want ) { return $true }
			return ( ConvertTo-NormalisedThumbprint ( [Text.Encoding]::UTF8.GetString( $identifier ) ) ) -eq $want
		}
		$text = [string] $identifier
		if( ( ConvertTo-NormalisedThumbprint $text ) -eq $want -and $text -match '^[0-9A-Fa-f\s]+$' ) { return $true }
		try { return [Convert]::ToHexString( [Convert]::FromBase64String( $text ) ) -eq $want }
		catch [FormatException] { return $false }
	}
	if( $null -ne $NotAfter -and $AppKey.EndDateTime )
	{
		return [math]::Abs( ( ( [datetime] $AppKey.EndDateTime ).ToUniversalTime() - ( [datetime] $NotAfter ).ToUniversalTime() ).TotalSeconds ) -lt 1
	}
	$false
}

function Get-StaleCredential {
	<# An app's certificate credentials other than this certificate: removed once the service uses the new one. #>
	param( [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $AppKey, [Parameter( Mandatory )] [string] $Thumbprint, [Nullable[datetime]] $NotAfter )
	, @( $AppKey | Where-Object {
			$_.Type -eq 'AsymmetricX509Cert' -and -not ( Test-KeyCredentialMatch -AppKey $_ -Thumbprint $Thumbprint -NotAfter $NotAfter )
		} )
}

function Get-RemovalPlan {
	<#
	The steps of -Remove, in order: each tenant's role assignments, then its app (the role assignments first, so
	none is left orphaned), then the configuration, then install or uninstall, then the certificate if nothing uses
	it any more. Each tenant: TenantId, AppId (or $null), Assignments.
	#>
	param(
		[Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Tenant,
		[Parameter( Mandatory )] [int] $RemainingDirectoryCount,
		[Parameter( Mandatory )] [bool] $CertificateStillUsed,
		[Parameter( Mandatory )] [bool] $HasCertificate,
		[switch] $SkipInstall
	)
	$steps = [System.Collections.Generic.List[object]]::new()
	foreach( $t in $Tenant )
	{
		foreach( $assignment in @( $t.Assignments ) ) { $steps.Add( [pscustomobject]@{ Step = 'RoleAssignment'; TenantId = $t.TenantId; Target = $assignment } ) }
		if( $t.AppId ) { $steps.Add( [pscustomobject]@{ Step = 'App'; TenantId = $t.TenantId; Target = $t.AppId } ) }
	}
	$steps.Add( [pscustomobject]@{ Step = 'Configuration'; TenantId = $null; Target = $null } )
	if( -not $SkipInstall )
	{
		$step = if( $RemainingDirectoryCount -gt 0 ) { 'Install' } else { 'Uninstall' }
		$steps.Add( [pscustomobject]@{ Step = $step; TenantId = $null; Target = $null } )
	}
	if( $HasCertificate -and -not $CertificateStillUsed -and -not $SkipInstall )
	{
		$steps.Add( [pscustomobject]@{ Step = 'Certificate'; TenantId = $null; Target = $null } )
	}
	, $steps.ToArray()
}

function Get-DefaultServiceName {
	[OutputType( [string] )]
	param()
	if( $IsWindows ) { 'DynamicFirewallUpdater' } else { 'dynamicfirewallupdater' }
}

function Get-MachineAppName {
	<# The display name of this machine's app registration, in every tenant; also its certificate's subject. #>
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] [string] $MachineName )
	"Dynamic Firewall Updater ($MachineName)"
}

function Get-ServerKey {
	<# Identifies a SQL server across the configuration and Azure: subscription, resource group and name. #>
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] [string] $SubscriptionId, [Parameter( Mandatory )] [string] $ResourceGroup, [Parameter( Mandatory )] [string] $Name )
	"$SubscriptionId/$ResourceGroup/$Name".ToLowerInvariant()
}

function Format-Scope {
	<# A SQL server's resource ID as resource group/server, for messages; any other scope as it is. #>
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] [string] $Scope )
	if( $Scope -match '/resourceGroups/([^/]+)/providers/Microsoft\.Sql/servers/([^/]+)/?$' ) { return "$( $Matches[1] )/$( $Matches[2] )" }
	$Scope
}

function Get-DirectoryList {
	<# The directories (tenants) in parsed settings, one by one: wrap the call in @() for a list. #>
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings )
	Get-JsonMember ( Get-JsonMember $Settings 'Azure' ) 'Directories' | Where-Object { $_ -is [System.Collections.IDictionary] }
}

function Set-DirectoryList {
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Directory )
	$azure = Get-JsonMember $Settings 'Azure'
	if( $azure -isnot [System.Collections.IDictionary] )
	{
		$azure = [ordered]@{}
		Set-JsonMember -Object $Settings -Name 'Azure' -Value $azure
	}
	Set-JsonMember -Object $azure -Name 'Directories' -Value ( [object[]] $Directory )
}

function Get-DirectoryId {
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] $Directory )
	( [string]( Get-JsonMember $Directory 'Id' ) ).Trim().ToLowerInvariant()
}

function Find-Directory {
	<# A tenant's entry in parsed settings, or $null. #>
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [Parameter( Mandatory )] [string] $TenantId )
	Get-DirectoryList $Settings | Where-Object { ( Get-DirectoryId $_ ) -eq $TenantId } | Select-Object -First 1
}

function Get-DirectoryAppId {
	<# The application ID a directory signs in as. #>
	[OutputType( [string] )]
	param( [AllowNull()] $Directory )
	( [string]( Get-JsonMember ( Get-JsonMember $Directory 'ServicePrincipal' ) 'Id' ) ).Trim().ToLowerInvariant()
}

function Get-DirectoryServer {
	<# The SQL servers a directory lists, each with SubscriptionId, ResourceGroup, Name and Key. #>
	param( [AllowNull()] $Directory )
	foreach( $subscription in @( Get-JsonMember $Directory 'Subscriptions' ) )
	{
		foreach( $group in @( Get-JsonMember $subscription 'ResourceGroups' ) )
		{
			foreach( $name in @( Get-JsonMember $group 'SqlServers' ) )
			{
				if( -not $name ) { continue }
				$subscriptionId = ( [string]( Get-JsonMember $subscription 'Id' ) ).Trim()
				$groupName = [string]( Get-JsonMember $group 'Name' )
				[pscustomobject]@{
					SubscriptionId = $subscriptionId
					ResourceGroup  = $groupName
					Name           = [string] $name
					Key            = Get-ServerKey -SubscriptionId $subscriptionId -ResourceGroup $groupName -Name $name
				}
			}
		}
	}
}

function Get-DirectoryCertificateReference {
	<# The certificate a directory names: @{ CertificateThumbprint } or @{ CertificatePath }, or $null. #>
	param( [AllowNull()] $Directory )
	$principal = Get-JsonMember $Directory 'ServicePrincipal'
	$thumbprint = ConvertTo-NormalisedThumbprint ( Get-JsonMember $principal 'CertificateThumbprint' )
	if( $thumbprint ) { return [ordered]@{ CertificateThumbprint = $thumbprint } }
	$path = [string]( Get-JsonMember $principal 'CertificatePath' )
	if( $path ) { return [ordered]@{ CertificatePath = $path } }
	$null
}

function Test-CertificateReferenced {
	<# Whether any directory names this certificate. #>
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [Parameter( Mandatory )] [System.Collections.IDictionary] $Reference )
	foreach( $directory in ( Get-DirectoryList $Settings ) )
	{
		$named = Get-DirectoryCertificateReference $directory
		foreach( $key in $Reference.Keys ) { if( $named -and $named[$key] -and $named[$key] -eq $Reference[$key] ) { return $true } }
	}
	$false
}

function New-SubscriptionList {
	<# The Subscriptions section for these servers, sorted so that the same servers always give the same text. #>
	param( [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Server )
	, @( $Server | Group-Object SubscriptionId | Sort-Object Name | ForEach-Object {
			[ordered]@{
				Id             = $_.Name
				ResourceGroups = @( $_.Group | Group-Object ResourceGroup | Sort-Object Name | ForEach-Object {
						[ordered]@{ Name = $_.Name; SqlServers = @( $_.Group | ForEach-Object Name | Sort-Object -Unique ) }
					} )
			}
		} )
}

function Merge-DirectoryConfiguration {
	<#
	The settings with one tenant's entry signing in as the app with the certificate, for exactly these servers. No
	servers removes the entry. An entry that already lists the same servers keeps its layout, so that nothing
	changed writes nothing. Other tenants and every other setting are kept. The input isn't changed.
	#>
	[OutputType( [System.Collections.IDictionary] )]
	param(
		[Parameter( Mandatory )] [System.Collections.IDictionary] $Settings,
		[Parameter( Mandatory )] [string] $TenantId,
		[AllowNull()] [string] $ClientId,
		[Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Server,
		[AllowNull()] [System.Collections.IDictionary] $Certificate
	)
	$result = Copy-Setting $Settings
	$directories = [System.Collections.Generic.List[object]]::new()
	$placed = $false
	foreach( $directory in @( Get-DirectoryList $result ) )
	{
		if( ( Get-DirectoryId $directory ) -ne $TenantId ) { $directories.Add( $directory ); continue }
		# One entry per tenant: the updater keeps one sign-in for each
		if( $placed -or -not $Server ) { continue }
		$placed = $true

		$principal = [ordered]@{ Id = $ClientId }
		foreach( $key in $Certificate.Keys ) { $principal[$key] = $Certificate[$key] }
		Set-JsonMember -Object $directory -Name 'ServicePrincipal' -Value $principal

		$have = @( Get-DirectoryServer $directory | ForEach-Object Key | Sort-Object -Unique ) -join "`n"
		$want = @( $Server | ForEach-Object Key | Sort-Object -Unique ) -join "`n"
		if( $have -ne $want ) { Set-JsonMember -Object $directory -Name 'Subscriptions' -Value ( New-SubscriptionList $Server ) }
		$directories.Add( $directory )
	}
	if( $Server -and -not $placed )
	{
		$principal = [ordered]@{ Id = $ClientId }
		foreach( $key in $Certificate.Keys ) { $principal[$key] = $Certificate[$key] }
		$directories.Add( [ordered]@{ Id = $TenantId; ServicePrincipal = $principal; Subscriptions = ( New-SubscriptionList $Server ) } )
	}
	Set-DirectoryList $result $directories.ToArray()
	$result
}

function Get-ServiceConfigDir {
	<# The --config folder in a Windows service's command line, or the DFU_CONFIG_DIR in a systemd unit; or $null. #>
	[OutputType( [string] )]
	param( [AllowNull()] [AllowEmptyString()] [string] $Definition )
	if( $Definition -match '(?m)^Environment="?DFU_CONFIG_DIR=([^"\r\n]+)"?\s*$' ) { return $Matches[1].Replace( '%%', '%' ) }
	if( $Definition -match '--config\s+(?:"([^"]+)"|(\S+))' ) { return $( if( $Matches[1] ) { $Matches[1] } else { $Matches[2] } ) }
	$null
}

#endregion

#region The configuration file

function Read-MachineSetting {
	<# The machine settings file: its parsed settings, whether it exists, and whether it has comments. #>
	param( [Parameter( Mandatory )] [string] $Path )
	if( -not ( Test-Path -LiteralPath $Path ) )
	{
		return [pscustomobject]@{ Settings = [ordered]@{}; Exists = $false; HasComments = $false }
	}
	$text = Get-Content -LiteralPath $Path -Raw
	$settings = if( [string]::IsNullOrWhiteSpace( $text ) ) { [ordered]@{} } else { $text | ConvertFrom-Json -AsHashtable }
	if( $settings -isnot [System.Collections.IDictionary] ) { throw "$Path doesn't hold a JSON object." }
	[pscustomobject]@{ Settings = $settings; Exists = $true; HasComments = ( Test-JsonHasComment $text ) }
}

function Write-MachineSetting {
	<#
	Writes the settings, backing up an existing file first. Overwriting in place keeps the file's permissions; a
	new file on Linux is made readable only by its owner. Returns the backup's path, or $null.
	#>
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] [string] $Path, [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [datetime] $Now = ( Get-Date ) )
	$json = ( $Settings | ConvertTo-Json -Depth 32 ) + [Environment]::NewLine
	$backup = $null
	if( Test-Path -LiteralPath $Path )
	{
		$backup = '{0}.{1:yyyyMMdd-HHmmss}.bak' -f $Path, $Now
		for( $n = 2; Test-Path -LiteralPath $backup; $n++ ) { $backup = '{0}.{1:yyyyMMdd-HHmmss}-{2}.bak' -f $Path, $Now, $n }
		Copy-Item -LiteralPath $Path -Destination $backup
		# The copy would take the folder's permissions: the file may be restricted because it holds a secret
		if( $IsWindows ) { Get-Acl -LiteralPath $Path | Set-Acl -LiteralPath $backup }
		[IO.File]::WriteAllText( $Path, $json )
	}
	else
	{
		Write-NewPrivateFile -Path $Path -Bytes ( [Text.UTF8Encoding]::new( $false ).GetBytes( $json ) )
	}
	$backup
}

function Write-NewPrivateFile {
	<# Creates a file; on Linux and macOS it is created readable and writable by its owner only (0600). #>
	param( [Parameter( Mandatory )] [string] $Path, [Parameter( Mandatory )] [byte[]] $Bytes )
	$options = [IO.FileStreamOptions]::new()
	$options.Mode = [IO.FileMode]::CreateNew
	$options.Access = [IO.FileAccess]::Write
	if( -not $IsWindows ) { $options.UnixCreateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite }
	$stream = [IO.FileStream]::new( $Path, $options )
	try { $stream.Write( $Bytes, 0, $Bytes.Length ) }
	finally { $stream.Dispose() }
}

#endregion

#region Certificates

function ConvertTo-CertificateInfo {
	param( [Parameter( Mandatory )] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate, [Parameter( Mandatory )] [System.Collections.IDictionary] $Reference, [Parameter( Mandatory )] [string] $Location )
	[pscustomobject]@{
		Thumbprint = $Certificate.Thumbprint.ToUpperInvariant()
		NotBefore  = $Certificate.NotBefore
		NotAfter   = $Certificate.NotAfter
		RawData    = $Certificate.RawData
		Subject    = $Certificate.Subject
		Reference  = $Reference
		Location   = $Location
	}
}

function Find-MachineCertificate {
	<# The certificate a reference names, or $null if it can't be found or has no private key. #>
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Reference, [Parameter( Mandatory )] [string] $ConfigDir )
	if( $Reference['CertificateThumbprint'] )
	{
		if( -not $IsWindows ) { return $null }
		$thumbprint = ConvertTo-NormalisedThumbprint $Reference['CertificateThumbprint']
		$certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint" -ErrorAction SilentlyContinue
		if( -not $certificate -or -not $certificate.HasPrivateKey ) { return $null }
		return ConvertTo-CertificateInfo -Certificate $certificate -Reference ( [ordered]@{ CertificateThumbprint = $thumbprint } ) -Location "Cert:\LocalMachine\My\$thumbprint"
	}
	if( -not $Reference['CertificatePath'] ) { return $null }
	$path = [IO.Path]::GetFullPath( [string] $Reference['CertificatePath'], $ConfigDir )
	if( -not ( Test-Path -LiteralPath $path ) -or $path -notlike '*.pem' ) { return $null }
	try
	{
		$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile( $path )
		ConvertTo-CertificateInfo -Certificate $certificate -Reference ( [ordered]@{ CertificatePath = $path } ) -Location $path
	}
	catch [System.Security.Cryptography.CryptographicException]
	{
		Write-Warning "Can't read the certificate in ${path}: $( $_.Exception.Message )"
		$null
	}
}

function Find-CurrentCertificate {
	<#
	This machine's certificate: the newest of those the configuration names; failing that, the newest made by this
	script (by subject in LocalMachine\My, or dfu-*.pem in the configuration folder).
	#>
	param( [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $Reference, [Parameter( Mandatory )] [string] $Subject, [Parameter( Mandatory )] [string] $ConfigDir )
	$found = @( foreach( $r in $Reference ) { Find-MachineCertificate $r -ConfigDir $ConfigDir } ) | Where-Object { $_ }
	if( -not $found )
	{
		$found = if( $IsWindows )
		{
			Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$Subject" -and $_.HasPrivateKey } |
				ForEach-Object { ConvertTo-CertificateInfo -Certificate $_ -Reference ( [ordered]@{ CertificateThumbprint = $_.Thumbprint } ) -Location "Cert:\LocalMachine\My\$( $_.Thumbprint )" }
		}
		else
		{
			Get-ChildItem -LiteralPath $ConfigDir -Filter 'dfu-*.pem' -File -ErrorAction SilentlyContinue |
				ForEach-Object { Find-MachineCertificate ( [ordered]@{ CertificatePath = $_.FullName } ) -ConfigDir $ConfigDir } | Where-Object { $_ }
		}
	}
	@( $found ) | Sort-Object NotAfter -Descending | Select-Object -First 1
}

function New-MachineCertificate {
	<#
	A new RSA certificate for this machine, valid for a year. Windows: in LocalMachine\My, its private key not
	exportable. Linux: a PEM file of certificate and unencrypted key in the configuration folder, mode 0600.
	#>
	param( [Parameter( Mandatory )] [string] $Subject, [Parameter( Mandatory )] [string] $ConfigDir )
	$notAfter = ( Get-Date ).AddYears( $script:CertificateLifetimeYears )
	if( $IsWindows )
	{
		$certificate = New-SelfSignedCertificate -Subject "CN=$Subject" -CertStoreLocation Cert:\LocalMachine\My `
			-KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
			-Provider 'Microsoft Software Key Storage Provider' -KeyUsage DigitalSignature -NotAfter $notAfter
		return ConvertTo-CertificateInfo -Certificate $certificate -Reference ( [ordered]@{ CertificateThumbprint = $certificate.Thumbprint } ) -Location "Cert:\LocalMachine\My\$( $certificate.Thumbprint )"
	}

	$rsa = [System.Security.Cryptography.RSA]::Create( 2048 )
	try
	{
		$request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
			"CN=$Subject", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1 )
		$request.CertificateExtensions.Add(
			[System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new( [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true ) )
		$certificate = $request.CreateSelfSigned( [datetimeoffset]::UtcNow.AddMinutes( -5 ), [datetimeoffset] $notAfter )
		# Part of the thumbprint in the name, so that old and new can sit side by side while renewing
		$path = Join-Path $ConfigDir ( 'dfu-{0}.pem' -f $certificate.Thumbprint.Substring( 0, 8 ).ToLowerInvariant() )
		$pem = $certificate.ExportCertificatePem() + "`n" + $rsa.ExportPkcs8PrivateKeyPem() + "`n"
		Write-NewPrivateFile -Path $path -Bytes ( [Text.Encoding]::ASCII.GetBytes( $pem ) )
		ConvertTo-CertificateInfo -Certificate $certificate -Reference ( [ordered]@{ CertificatePath = $path } ) -Location $path
	}
	finally { $rsa.Dispose() }
}

function Remove-MachineCertificate {
	param( [Parameter( Mandatory )] $Certificate )
	if( $Certificate.Reference['CertificateThumbprint'] )
	{
		Remove-Item -LiteralPath "Cert:\LocalMachine\My\$( $Certificate.Thumbprint )" -DeleteKey
	}
	else
	{
		Remove-Item -LiteralPath $Certificate.Reference['CertificatePath']
	}
	Write-Host "Removed the certificate $( $Certificate.Thumbprint ) ($( $Certificate.Location ))."
}

#endregion

#region Azure

function Invoke-Arm {
	<#
	An Azure Resource Manager request as the signed-in user. Returns the parsed response; throws on an error, with
	the error's code and HTTP status in the exception's Data.
	#>
	param( [string] $Method = 'GET', [string] $Path, [string] $Uri, $Body )
	$request = @{ Method = $Method }
	if( $Uri ) { $request.Uri = $Uri } else { $request.Path = $Path }
	if( $null -ne $Body ) { $request.Payload = $Body | ConvertTo-Json -Depth 10 -Compress }
	$response = Invoke-AzRestMethod @request
	$content = if( $response.Content ) { $response.Content | ConvertFrom-Json -AsHashtable } else { $null }
	if( $response.StatusCode -ge 400 )
	{
		$errorBody = Get-JsonMember $content 'error'
		$code = Get-JsonMember $errorBody 'code'
		$message = Get-JsonMember $errorBody 'message'
		$exception = [InvalidOperationException]::new( "$Method $( if( $Uri ) { $Uri } else { $Path } ): $( $response.StatusCode ) $code $message" )
		$exception.Data['Code'] = $code
		$exception.Data['StatusCode'] = [int] $response.StatusCode
		throw $exception
	}
	$content
}

function Get-ArmList {
	<# Every item of a paged Azure Resource Manager list. #>
	param( [Parameter( Mandatory )] [string] $Path )
	$page = Invoke-Arm -Path $Path
	while( $true )
	{
		foreach( $item in @( Get-JsonMember $page 'value' ) ) { if( $null -ne $item ) { $item } }
		$next = Get-JsonMember $page 'nextLink'
		if( -not $next ) { break }
		$page = Invoke-Arm -Uri $next
	}
}

function Use-AzTenant {
	<# Makes a tenant current, signing in to it again if Azure wants that (MFA, or a tenant not yet visited). #>
	param( [Parameter( Mandatory )] [string] $TenantId, [switch] $UseDeviceAuthentication )
	try
	{
		$null = Set-AzContext -Tenant $TenantId -ErrorAction Stop -WarningAction SilentlyContinue
	}
	catch
	{
		Write-Host "Signing in to tenant $TenantId."
		$null = Connect-AzAccount -Tenant $TenantId -UseDeviceAuthentication:$UseDeviceAuthentication -ErrorAction Stop -WarningAction SilentlyContinue
	}
	$context = Get-AzContext
	if( -not $context -or $context.Tenant.Id -ne $TenantId ) { throw "Couldn't switch to tenant $TenantId." }
}

function Get-UpdaterRoleGuid {
	<# The SQL Security Manager role definition's GUID, the same in every subscription. #>
	param( [Parameter( Mandatory )] [string] $SubscriptionId )
	$filter = [uri]::EscapeDataString( "roleName eq '$script:RoleName'" )
	$role = @( Get-ArmList "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions?api-version=$script:ArmApiVersion&`$filter=$filter" ) | Select-Object -First 1
	if( -not $role ) { throw "Can't find the role '$script:RoleName'." }
	$role.name
}

function Get-UpdaterRoleAssignment {
	<# The principal's SQL Security Manager role assignments in these subscriptions, each with Id and Scope. #>
	param( [Parameter( Mandatory )] [AllowEmptyCollection()] [string[]] $SubscriptionId, [Parameter( Mandatory )] [string] $PrincipalId, [Parameter( Mandatory )] [string] $RoleGuid )
	$seen = @{}
	foreach( $subscription in $SubscriptionId )
	{
		$filter = [uri]::EscapeDataString( "principalId eq '$PrincipalId'" )
		foreach( $assignment in ( Get-ArmList "/subscriptions/$subscription/providers/Microsoft.Authorization/roleAssignments?api-version=$script:ArmApiVersion&`$filter=$filter" ) )
		{
			$properties = Get-JsonMember $assignment 'properties'
			if( -not ( [string]( Get-JsonMember $properties 'roleDefinitionId' ) ).EndsWith( "/$RoleGuid", [StringComparison]::OrdinalIgnoreCase ) ) { continue }
			if( $seen.ContainsKey( $assignment.id ) ) { continue }
			$seen[$assignment.id] = $true
			[pscustomobject]@{ Id = $assignment.id; Scope = [string]( Get-JsonMember $properties 'scope' ) }
		}
	}
}

function Get-ScopePermission {
	<# The signed-in user's effective permissions at a scope. #>
	param( [Parameter( Mandatory )] [string] $Scope )
	@( Get-ArmList "$Scope/providers/Microsoft.Authorization/permissions?api-version=$script:ArmApiVersion" )
}

function New-UpdaterRoleAssignment {
	<# Grants the role at a scope, retrying while a new app's service principal reaches Azure Resource Manager. #>
	param( [Parameter( Mandatory )] [string] $Scope, [Parameter( Mandatory )] [string] $PrincipalId, [Parameter( Mandatory )] [string] $RoleGuid, [Parameter( Mandatory )] [string] $Description )
	$subscription = ( $Scope -split '/' )[2]
	$body = @{
		properties = @{
			roleDefinitionId = "/subscriptions/$subscription/providers/Microsoft.Authorization/roleDefinitions/$RoleGuid"
			principalId      = $PrincipalId
			principalType    = 'ServicePrincipal'
			description      = $Description
		}
	}
	for( $attempt = 1; ; $attempt++ )
	{
		try
		{
			$null = Invoke-Arm -Method PUT -Path "$Scope/providers/Microsoft.Authorization/roleAssignments/$( [guid]::NewGuid() )?api-version=$script:ArmApiVersion" -Body $body
			return
		}
		catch [InvalidOperationException]
		{
			$code = $_.Exception.Data['Code']
			if( $code -eq 'RoleAssignmentExists' ) { return }
			if( $code -ne 'PrincipalNotFound' -or $attempt -ge 12 ) { throw }
			Write-Host '  Waiting for the new app to reach Azure Resource Manager...'
			Start-Sleep -Seconds 10
		}
	}
}

function Remove-RoleAssignmentById {
	param( [Parameter( Mandatory )] [string] $Id )
	try { $null = Invoke-Arm -Method DELETE -Path "$( $Id )?api-version=$script:ArmApiVersion" }
	catch [InvalidOperationException] { if( $_.Exception.Data['StatusCode'] -ne 404 ) { throw } }
}

function Find-MachineApp {
	<# This machine's app registration in the current tenant, or $null. Throws if more than one has its name. #>
	param( [Parameter( Mandatory )] [string] $DisplayName )
	$apps = @( Get-AzADApplication -DisplayName $DisplayName )
	if( $apps.Count -gt 1 )
	{
		throw "More than one app registration is named '$DisplayName' ($( ( $apps | ForEach-Object AppId ) -join ', ' )). Delete the extra ones and run this again."
	}
	$apps | Select-Object -First 1
}

function Get-AppServicePrincipal {
	<# An app's service principal, waiting a while for a new one to appear. #>
	param( [Parameter( Mandatory )] [string] $AppId, [switch] $Create )
	for( $attempt = 1; ; $attempt++ )
	{
		$principal = Get-AzADServicePrincipal -ApplicationId $AppId -ErrorAction SilentlyContinue
		if( $principal ) { return $principal }
		if( $Create -and $attempt -eq 1 )
		{
			try { return New-AzADServicePrincipal -ApplicationId $AppId }
			catch { Write-Verbose "Service principal not created yet: $( $_.Exception.Message )" }
		}
		if( $attempt -ge 12 ) { throw "The service principal of app $AppId didn't appear." }
		Start-Sleep -Seconds 5
	}
}

function Add-AppCertificate {
	<# Adds the certificate's public part to an app as a credential, unless it's there already. #>
	param( [Parameter( Mandatory )] $App, [Parameter( Mandatory )] $Certificate )
	$credentials = @( Get-AzADAppCredential -ApplicationId $App.AppId | Where-Object { $_.Type -eq 'AsymmetricX509Cert' } )
	if( $credentials | Where-Object { Test-KeyCredentialMatch -AppKey $_ -Thumbprint $Certificate.Thumbprint -NotAfter $Certificate.NotAfter } ) { return $false }
	$null = New-AzADAppCredential -ApplicationId $App.AppId -CertValue ( [Convert]::ToBase64String( $Certificate.RawData ) ) `
		-StartDate $Certificate.NotBefore.ToUniversalTime() -EndDate $Certificate.NotAfter.ToUniversalTime()
	$true
}

function Remove-StaleAppCertificate {
	<# Removes an app's certificate credentials other than this certificate. #>
	param( [Parameter( Mandatory )] [string] $AppId, [Parameter( Mandatory )] $Certificate )
	$credentials = @( Get-AzADAppCredential -ApplicationId $AppId )
	foreach( $stale in ( Get-StaleCredential -AppKey $credentials -Thumbprint $Certificate.Thumbprint -NotAfter $Certificate.NotAfter ) )
	{
		Remove-AzADAppCredential -ApplicationId $AppId -KeyId $stale.KeyId
		Write-Host "  Removed an old certificate credential ($( $stale.KeyId )) from app $AppId."
	}
}

#endregion

#region Interaction

function Read-YesNo {
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] [string] $Prompt, [bool] $Default = $true )
	$hint = if( $Default ) { 'Y/n' } else { 'y/N' }
	while( $true )
	{
		$answer = Read-Host "$Prompt [$hint]"
		if( [string]::IsNullOrWhiteSpace( $answer ) ) { return $Default }
		switch -regex ( $answer.Trim() )
		{
			'^(y|yes)$' { return $true }
			'^(n|no)$' { return $false }
		}
	}
}

function Read-Selection {
	<# Asks for item numbers until the answer parses; returns the chosen 1-based numbers. #>
	param( [Parameter( Mandatory )] [string] $Prompt, [Parameter( Mandatory )] [int] $Count, [Parameter( Mandatory )] [AllowEmptyCollection()] [int[]] $Current )
	while( $true )
	{
		try
		{
			$chosen = ConvertFrom-SelectionText ( Read-Host $Prompt ) -Count $Count
			if( $null -eq $chosen ) { return , $Current }
			return , $chosen
		}
		catch { Write-Host "  $( $_.Exception.Message )" }
	}
}

#endregion

#region Main

function Invoke-ProgramCommand {
	<# Runs the updater's install or uninstall; returns its exit code. #>
	param( [Parameter( Mandatory )] [string] $Program, [Parameter( Mandatory )] [string[]] $Arguments )
	Write-Host ''
	Write-Host "Running: $Program $( $Arguments -join ' ' )"
	& $Program @Arguments | Out-Host
	$LASTEXITCODE
}

function Get-ServiceArgument {
	param( [Parameter( Mandatory )] [string] $Verb, [string] $ConfigDir, [string] $ServiceName, [string] $ServiceAccount )
	$arguments = @( $Verb )
	if( $ServiceName ) { $arguments += '--name', $ServiceName }
	if( $Verb -eq 'install' )
	{
		$arguments += '--config', $ConfigDir
		if( $ServiceAccount ) { $arguments += '--account', $ServiceAccount }
	}
	, $arguments
}

function Test-ServiceInstalled {
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] [string] $Name )
	if( $IsWindows ) { return [bool]( Get-Service -Name $Name -ErrorAction SilentlyContinue ) }
	$configHome = if( $env:XDG_CONFIG_HOME ) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
	Test-Path -LiteralPath ( Join-Path $configHome "systemd/user/$Name.service" )
}

function Assert-Prerequisite {
	param( [Parameter( Mandatory )] [string] $Program, [switch] $SkipInstall )
	if( -not ( $IsWindows -or $IsLinux ) ) { throw 'This script runs on Windows and Linux only.' }
	if( $IsWindows )
	{
		$principal = [Security.Principal.WindowsPrincipal]::new( [Security.Principal.WindowsIdentity]::GetCurrent() )
		if( -not $principal.IsInRole( [Security.Principal.WindowsBuiltInRole]::Administrator ) )
		{
			throw 'Run this in an elevated PowerShell 7 session (Run as administrator): it makes the certificate in LocalMachine\My and installs the service.'
		}
	}
	elseif( [Environment]::UserName -eq 'root' )
	{
		throw "Run this as the user the service is for, not as root: the service is that user's systemd user unit."
	}
	if( -not $SkipInstall -and -not ( Test-Path -LiteralPath $Program ) )
	{
		throw "Can't find the program at $Program. Run this script from the release folder, or name the program with -ProgramPath (or use -SkipInstall)."
	}

	$missing = @( $script:RequiredModules | Where-Object { -not ( Get-Module -ListAvailable -Name $_ ) } )
	if( $missing )
	{
		if( -not ( Read-YesNo "This needs the PowerShell modules $( $missing -join ', ' ). Install them for the current user from the PowerShell Gallery?" ) )
		{
			throw "Install $( $missing -join ', ' ) and run this again."
		}
		Install-Module -Name $missing -Scope CurrentUser -Repository PSGallery -Force
	}
	Import-Module $script:RequiredModules
}

function Connect-Azure {
	param( [string] $FirstTenant, [switch] $UseDeviceAuthentication )
	$connect = @{ UseDeviceAuthentication = $UseDeviceAuthentication; ErrorAction = 'Stop'; WarningAction = 'SilentlyContinue' }
	if( $FirstTenant ) { $connect.Tenant = $FirstTenant }
	Write-Host 'Signing in to Azure as yourself (used only while this script runs).'
	$null = Connect-AzAccount @connect
}

function Resolve-TenantId {
	<# A tenant ID for an ID or domain, signing in to it if needed. #>
	param( [Parameter( Mandatory )] [string] $Name, [switch] $UseDeviceAuthentication )
	$id = [guid]::Empty
	if( [guid]::TryParse( $Name, [ref] $id ) ) { return $id.ToString() }
	$null = Connect-AzAccount -Tenant $Name -UseDeviceAuthentication:$UseDeviceAuthentication -ErrorAction Stop -WarningAction SilentlyContinue
	( Get-AzContext ).Tenant.Id.ToLowerInvariant()
}

function Assert-RoleAssignmentRight {
	<# Stops, before anything is created, if the user can't grant or remove the role where it's needed. #>
	param( [Parameter( Mandatory )] [AllowEmptyCollection()] [object[]] $State, [switch] $UseDeviceAuthentication )
	$problems = foreach( $tenantState in $State )
	{
		Use-AzTenant -TenantId $tenantState.TenantId -UseDeviceAuthentication:$UseDeviceAuthentication
		foreach( $scope in $tenantState.Changes.Add )
		{
			if( -not ( Test-ActionAllowed 'Microsoft.Authorization/roleAssignments/write' ( Get-ScopePermission $scope ) ) ) { "  grant a role on $( Format-Scope $scope ) ($scope)" }
		}
		foreach( $assignment in $tenantState.Changes.Remove )
		{
			if( -not ( Test-ActionAllowed 'Microsoft.Authorization/roleAssignments/delete' ( Get-ScopePermission $assignment.Scope ) ) ) { "  remove the role assignment on $( Format-Scope $assignment.Scope ) ($( $assignment.Scope ))" }
		}
	}
	if( $problems )
	{
		throw ( "Your account can't do all of this, so nothing has been changed:`n" + ( $problems -join "`n" ) +
			"`nYou need Owner, User Access Administrator or Role Based Access Control Administrator there: activate it in PIM if it's eligible, then run this again." )
	}
}

function Get-ServiceDefinition {
	<# The installed service's command line (Windows) or unit file (Linux), or $null. #>
	[OutputType( [string] )]
	param( [Parameter( Mandatory )] [string] $Name )
	if( $IsWindows )
	{
		$service = Get-CimInstance -ClassName Win32_Service | Where-Object Name -eq $Name
		if( $service ) { return $service.PathName }
		return $null
	}
	$configHome = if( $env:XDG_CONFIG_HOME ) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
	$unit = Join-Path $configHome "systemd/user/$Name.service"
	if( Test-Path -LiteralPath $unit ) { return Get-Content -LiteralPath $unit -Raw }
	$null
}

function Get-DefaultConfigDir {
	<# The folder the installed service uses; otherwise DFU_CONFIG_DIR; otherwise the platform's usual place. #>
	[OutputType( [string] )]
	param( [AllowNull()] [AllowEmptyString()] [string] $ServiceDefinition )
	$installed = Get-ServiceConfigDir $ServiceDefinition
	if( $installed ) { return $installed }
	if( $env:DFU_CONFIG_DIR ) { return $env:DFU_CONFIG_DIR }
	if( $IsWindows ) { return Join-Path $env:ProgramData 'DynamicFirewallUpdater\config' }
	$configHome = if( $env:XDG_CONFIG_HOME ) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
	Join-Path $configHome 'dynamicfirewallupdater'
}

function Get-OwnTenant {
	<#
	The configured tenants this script set up: those whose certificate is one it made, told by its subject. Worked
	out without signing in, so that a tenant configured some other way is never visited unless chosen.
	#>
	param( [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [Parameter( Mandatory )] [string] $Subject, [Parameter( Mandatory )] [string] $ConfigDir )
	$tenants = foreach( $directory in @( Get-DirectoryList $Settings ) )
	{
		$reference = Get-DirectoryCertificateReference $directory
		if( -not $reference ) { continue }
		$certificate = Find-MachineCertificate $reference -ConfigDir $ConfigDir
		if( $certificate -and $certificate.Subject -eq "CN=$Subject" ) { Get-DirectoryId $directory }
	}
	, @( $tenants | Select-Object -Unique )
}

function Select-Tenant {
	<# The tenants to set up: those this script set up already, plus any chosen from the list or named. #>
	param(
		[Parameter( Mandatory )] [AllowEmptyCollection()] [string[]] $Own,
		[Parameter( Mandatory )] [AllowEmptyCollection()] [string[]] $Configured,
		[switch] $UseDeviceAuthentication
	)
	$tenants = @( Get-AzTenant | Sort-Object Name )
	Write-Host ''
	Write-Host 'Tenants your account can reach ([x]: set up by this script already, always included):'
	for( $i = 0; $i -lt $tenants.Count; $i++ )
	{
		$t = $tenants[$i]
		$mark = if( $t.Id -in $Own ) { '[x]' } else { '[ ]' }
		$note = if( $t.Id -in $Configured -and $t.Id -notin $Own ) { '  configured another way: left alone unless you choose it' } else { '' }
		Write-Host ( '  {0} {1,3}  {2}  ({3}, {4}){5}' -f $mark, ( $i + 1 ), $t.Name, $t.DefaultDomain, $t.Id, $note )
	}
	$chosen = [System.Collections.Generic.List[string]]::new()
	foreach( $id in $Own ) { $chosen.Add( $id ) }

	while( $true )
	{
		$answer = Read-Host 'Tenants to add, by number (e.g. 1,3), tenant ID or domain; Enter when done'
		if( [string]::IsNullOrWhiteSpace( $answer ) ) { break }
		foreach( $token in ( $answer -split '[\s,]+' | Where-Object { $_ } ) )
		{
			if( $token -match '^\d+(-\d+)?$' )
			{
				try { foreach( $n in ( ConvertFrom-SelectionText $token -Count $tenants.Count ) ) { $chosen.Add( $tenants[$n - 1].Id ) } }
				catch { Write-Host "  $( $_.Exception.Message )" }
			}
			else
			{
				try { $chosen.Add( ( Resolve-TenantId $token -UseDeviceAuthentication:$UseDeviceAuthentication ) ) }
				catch { Write-Host "  Couldn't sign in to tenant '$token': $( $_.Exception.Message )" }
			}
		}
		Write-Host "  Chosen so far: $( ( $chosen | Select-Object -Unique ) -join ', ' )"
	}
	, @( $chosen | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique )
}

function Get-SqlServer {
	<# Every Azure SQL server in a subscription. #>
	param( [Parameter( Mandatory )] $Subscription )
	foreach( $server in ( Get-ArmList "/subscriptions/$( $Subscription.Id )/providers/Microsoft.Sql/servers?api-version=$script:SqlApiVersion" ) )
	{
		$group = ( $server.id -split '/' )[4]
		[pscustomobject]@{
			SubscriptionId   = $Subscription.Id
			SubscriptionName = $Subscription.Name
			ResourceGroup    = $group
			Name             = $server.name
			Key              = Get-ServerKey -SubscriptionId $Subscription.Id -ResourceGroup $group -Name $server.name
			Id               = $server.id
		}
	}
}

function Test-DelegatedSubscription {
	<# Whether a subscription belongs to another tenant and is reached through Azure Lighthouse. #>
	[OutputType( [bool] )]
	param( [Parameter( Mandatory )] $Subscription, [Parameter( Mandatory )] [string] $TenantId )
	$property = $Subscription.PSObject.Properties['HomeTenantId']
	[bool]( $property -and $property.Value -and $property.Value -ne $TenantId )
}

function Get-TenantState {
	<# This machine's app in a tenant, its role assignments, the servers there and its entry in the settings (current tenant). #>
	param( [Parameter( Mandatory )] [string] $TenantId, [Parameter( Mandatory )] [string] $AppName, [Parameter( Mandatory )] [System.Collections.IDictionary] $Settings, [bool] $Own )
	$app = Find-MachineApp -DisplayName $AppName
	$principal = if( $app ) { Get-AzADServicePrincipal -ApplicationId $app.AppId -ErrorAction SilentlyContinue } else { $null }
	$all = @( Get-AzSubscription -TenantId $TenantId -WarningAction SilentlyContinue | Where-Object { $_.State -eq 'Enabled' } )
	$subscriptions = @( $all | Where-Object { -not ( Test-DelegatedSubscription $_ -TenantId $TenantId ) } )
	$delegated = @( $all | Where-Object { Test-DelegatedSubscription $_ -TenantId $TenantId } )
	$roleGuid = if( $subscriptions ) { Get-UpdaterRoleGuid -SubscriptionId $subscriptions[0].Id } else { $null }
	$assignments = if( $principal -and $roleGuid )
	{
		@( Get-UpdaterRoleAssignment -SubscriptionId @( $subscriptions.Id ) -PrincipalId $principal.Id -RoleGuid $roleGuid )
	}
	else { @() }

	$servers = @( foreach( $subscription in $subscriptions ) { Get-SqlServer -Subscription $subscription } ) | Sort-Object ResourceGroup, Name
	$directory = Find-Directory -Settings $Settings -TenantId $TenantId
	$configured = @( Get-DirectoryServer $directory )
	$visible = @( $servers | ForEach-Object Key )
	[pscustomobject]@{
		TenantId    = $TenantId
		App         = $app
		Principal   = $principal
		RoleGuid    = $roleGuid
		Assignments = @( $assignments )
		Servers     = @( $servers )
		Delegated   = @( foreach( $subscription in $delegated ) { Get-SqlServer -Subscription $subscription } )
		Directory   = $directory
		# Whether the entry is this script's: it signs in as this machine's app, or with this machine's certificate
		Managed     = [bool]( $directory -and ( $Own -or ( $app -and ( Get-DirectoryAppId $directory ) -eq $app.AppId ) ) )
		Configured  = $configured
		# Configured servers the account can't see now: deleted, or in a subscription it has no role in (PIM?)
		Unseen      = @( $configured | Where-Object { $_.Key -notin $visible } )
		Selections  = @()
		Skip        = $false
		DeleteApp   = $false
		Changes     = [pscustomobject]@{ Add = @(); Remove = @() }
	}
}

function Select-SqlServer {
	<# Lists a tenant's SQL servers and asks which to keep up to date. Sets Selections, or Skip to leave the tenant alone. #>
	param( [Parameter( Mandatory )] $State )
	Write-Host ''
	foreach( $server in $State.Delegated )
	{
		Write-Host "  Skipping $( $server.ResourceGroup )/$( $server.Name ) ($( $server.SubscriptionName )): it's reached through Azure Lighthouse. Sign in to its own tenant instead."
	}

	if( $State.Directory -and -not $State.Managed )
	{
		$other = Get-DirectoryAppId $State.Directory
		Write-Host "Tenant $( $State.TenantId ) is configured already, signing in as another app ($other)."
		if( $State.Unseen )
		{
			Write-Host "  Your account can't see all the servers it lists ($( ( $State.Unseen | ForEach-Object Name ) -join ', ' )), so this machine's app couldn't take over. Left as it is. If you have a role there through PIM, activate it and run this again."
			$State.Skip = $true
			return
		}
		if( -not ( Read-YesNo "  Switch it to this machine's own app and certificate?" -Default $false ) )
		{
			Write-Host '  Left as it is.'
			$State.Skip = $true
			return
		}
	}

	if( $State.Unseen )
	{
		Write-Host "  Configured, but your account can't see them now: $( ( $State.Unseen | ForEach-Object { "$( $_.ResourceGroup )/$( $_.Name )" } ) -join ', ' )."
		if( -not ( Read-YesNo '  Keep them? (Say no only if they have been deleted.)' ) ) { $State.Unseen = @() }
	}
	if( -not $State.Servers )
	{
		Write-Host "  No SQL servers in tenant $( $State.TenantId ) that your account can see."
		return
	}

	Write-Host "SQL servers in tenant $( $State.TenantId ) ([x]: configured on this machine already):"
	$configured = @( $State.Configured | ForEach-Object Key )
	$current = [System.Collections.Generic.List[int]]::new()
	for( $i = 0; $i -lt $State.Servers.Count; $i++ )
	{
		$server = $State.Servers[$i]
		$mark = '[ ]'
		if( $server.Key -in $configured ) { $current.Add( $i + 1 ); $mark = '[x]' }
		Write-Host ( '  {0} {1,3}  {2}  ({3}, {4})' -f $mark, ( $i + 1 ), $server.Name, $server.ResourceGroup, $server.SubscriptionName )
	}
	$chosen = Read-Selection -Prompt "Servers to keep up to date, e.g. 1,3-5 (Enter keeps those marked [x]; 'none' for none)" -Count $State.Servers.Count -Current $current.ToArray()
	$State.Selections = @( foreach( $n in $chosen ) { $State.Servers[$n - 1] } )
}

function Invoke-Setup {
	param( [Parameter( Mandatory )] $Context )
	$c = $Context
	$file = Read-MachineSetting $c.ConfigFile
	$original = $file.Settings
	$configured = @( Get-DirectoryList $original | ForEach-Object { Get-DirectoryId $_ } )
	$own = Get-OwnTenant -Settings $original -Subject $c.AppName -ConfigDir $c.ConfigDir

	Connect-Azure -FirstTenant ( @( $own ) + @( $c.Tenant ) | Select-Object -First 1 ) -UseDeviceAuthentication:$c.UseDeviceAuthentication
	$tenants = if( $c.Tenant )
	{
		@( $own ) + @( $c.Tenant | ForEach-Object { Resolve-TenantId $_ -UseDeviceAuthentication:$c.UseDeviceAuthentication } ) | Select-Object -Unique
	}
	else { Select-Tenant -Own $own -Configured $configured -UseDeviceAuthentication:$c.UseDeviceAuthentication }
	if( -not $tenants ) { Write-Host 'No tenant chosen; nothing to do.'; return }

	$states = @( foreach( $tenantId in $tenants )
		{
			Use-AzTenant -TenantId $tenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
			$state = Get-TenantState -TenantId $tenantId -AppName $c.AppName -Settings $original -Own ( $tenantId -in $own )
			Select-SqlServer -State $state
			if( $state.Skip ) { continue }
			if( -not $state.Selections -and -not $state.Unseen -and $state.App )
			{
				$state.DeleteApp = Read-YesNo "  Nothing chosen in tenant $tenantId. Delete this machine's app there ($( $state.App.AppId )) too?"
			}
			# A server kept though it can't be seen keeps its role too
			$kept = @( $state.Unseen | ForEach-Object { "/subscriptions/$( $_.SubscriptionId )/resourceGroups/$( $_.ResourceGroup )/providers/Microsoft.Sql/servers/$( $_.Name )" } )
			$state.Changes = Get-RoleAssignmentChange -Current @( $state.Assignments | Where-Object { $_.Scope -notin $kept } ) -DesiredScope @( $state.Selections | ForEach-Object Id )
			$state
		} )
	if( -not $states ) { Write-Host 'Nothing to do.'; return }

	Assert-RoleAssignmentRight -State $states -UseDeviceAuthentication:$c.UseDeviceAuthentication

	# The certificate, shared by this machine's apps in every tenant
	$references = @( Get-DirectoryList $original | Where-Object { ( Get-DirectoryId $_ ) -in $own } | ForEach-Object { Get-DirectoryCertificateReference $_ } )
	$current = Find-CurrentCertificate -Reference $references -Subject $c.AppName -ConfigDir $c.ConfigDir
	$needed = [bool]( $states | Where-Object { $_.Selections -or $_.Unseen } )
	$certificate = $current
	$replaced = $null
	if( $needed )
	{
		$action = Get-CertificateAction -NotAfter $( if( $current ) { $current.NotAfter } else { $null } ) -Now ( Get-Date ) -Renew:$c.RenewCertificate
		if( $action -ne 'Keep' )
		{
			$certificate = New-MachineCertificate -Subject $c.AppName -ConfigDir $c.ConfigDir
			$replaced = $current
			Write-Host "Made a new certificate $( $certificate.Thumbprint ) ($( $certificate.Location )), valid until $( $certificate.NotAfter.ToString( 'yyyy-MM-dd' ) )."
		}
		else
		{
			Write-Host "Using the certificate $( $certificate.Thumbprint ) ($( $certificate.Location )), valid until $( $certificate.NotAfter.ToString( 'yyyy-MM-dd' ) )."
		}
	}

	# Apps, credentials and role assignments
	$settings = $original
	foreach( $state in $states )
	{
		Use-AzTenant -TenantId $state.TenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
		Write-Host ''
		Write-Host "Tenant $( $state.TenantId ):"
		$acted = $false
		$servers = @( $state.Selections ) + @( $state.Unseen )
		if( $servers )
		{
			if( -not $state.App )
			{
				$state.App = New-AzADApplication -DisplayName $c.AppName -SignInAudience AzureADMyOrg `
					-Note "Dynamic Firewall Updater on $( $c.MachineName ), made by Setup-DynamicFirewallUpdater.ps1"
				Write-Host "  Created the app '$( $c.AppName )' ($( $state.App.AppId ))."
				$acted = $true
			}
			if( -not $state.Principal ) { $state.Principal = Get-AppServicePrincipal -AppId $state.App.AppId -Create }
			if( Add-AppCertificate -App $state.App -Certificate $certificate ) { Write-Host '  Added the certificate to the app.'; $acted = $true }
		}
		foreach( $scope in $state.Changes.Add )
		{
			New-UpdaterRoleAssignment -Scope $scope -PrincipalId $state.Principal.Id -RoleGuid $state.RoleGuid -Description "Dynamic Firewall Updater on $( $c.MachineName )"
			Write-Host "  Granted $script:RoleName on $( Format-Scope $scope )."
			$acted = $true
		}
		foreach( $assignment in $state.Changes.Remove )
		{
			Remove-RoleAssignmentById -Id $assignment.Id
			Write-Host "  Removed $script:RoleName on $( Format-Scope $assignment.Scope )."
			$acted = $true
		}
		if( $servers -and $state.Directory -and -not $state.Managed )
		{
			Write-Host "  This machine no longer signs in there as app $( Get-DirectoryAppId $state.Directory ). Remove that app, or its credential for this machine, if nothing else uses it: this script doesn't."
		}
		$clientId = if( $state.App ) { $state.App.AppId } else { $null }
		$reference = if( $certificate ) { $certificate.Reference } else { $null }
		$settings = Merge-DirectoryConfiguration -Settings $settings -TenantId $state.TenantId -ClientId $clientId -Server $servers -Certificate $reference
		if( $state.DeleteApp )
		{
			Remove-AzADApplication -ObjectId $state.App.Id
			Write-Host "  Deleted the app $( $state.App.AppId )."
			$acted = $true
		}
		if( -not $acted ) { Write-Host '  Nothing to change in Azure.' }
	}

	# The configuration. Compared by what it says, so an empty Azure section isn't written for nothing
	$remaining = @( Get-DirectoryList $settings ).Count
	$changed = -not ( Test-SettingsEqual $original $settings ) -and ( $remaining -or $configured )
	if( $changed )
	{
		if( $file.HasComments ) { Write-Host "Note: $( $c.ConfigFile ) has comments; the rewritten file doesn't keep them (the backup does)." }
		$backup = Write-MachineSetting -Path $c.ConfigFile -Settings $settings
		Write-Host ''
		Write-Host "Wrote $( $c.ConfigFile )$( if( $backup ) { " (backup: $backup)" } )."
	}
	else
	{
		Write-Host ''
		Write-Host "The configuration is already as chosen: $( $c.ConfigFile ) is unchanged."
	}

	# The service
	$installed = $true
	$present = Test-ServiceInstalled $c.ServiceName
	if( $c.SkipInstall ) { Write-Host 'Skipping install, as asked.' }
	elseif( ( $changed -and ( $remaining -or $present ) ) -or ( $remaining -and -not $present ) )
	{
		$verb = if( $remaining ) { 'install' } else { 'uninstall' }
		$exit = Invoke-ProgramCommand $c.ProgramPath ( Get-ServiceArgument $verb -ConfigDir $c.ConfigDir -ServiceName $c.ServiceNameArgument -ServiceAccount $c.ServiceAccount )
		if( $exit -ne 0 )
		{
			$installed = $false
			Write-Warning "$verb failed (exit code $exit). The configuration is written; fix the problem and run this again. Old certificates and credentials are kept until then."
		}
	}
	else { Write-Host 'The service needs no change: not restarted.' }

	# Only now that the service uses the new certificate: remove old credentials, then the old certificate
	if( $installed -and -not $c.SkipInstall )
	{
		if( $needed )
		{
			foreach( $state in ( $states | Where-Object { $_.App -and -not $_.DeleteApp } ) )
			{
				Use-AzTenant -TenantId $state.TenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
				Remove-StaleAppCertificate -AppId $state.App.AppId -Certificate $certificate
			}
			if( $replaced -and -not ( Test-CertificateReferenced $settings $replaced.Reference ) ) { Remove-MachineCertificate $replaced }
		}
		elseif( $current -and -not ( Test-CertificateReferenced $settings $current.Reference ) -and -not ( $states | Where-Object { $_.App -and -not $_.DeleteApp } ) )
		{
			Remove-MachineCertificate $current
		}
	}
	Write-Host ''
	Write-Host 'Done.'
}

function Invoke-Removal {
	param( [Parameter( Mandatory )] $Context )
	$c = $Context
	$file = Read-MachineSetting $c.ConfigFile
	$original = $file.Settings
	$own = Get-OwnTenant -Settings $original -Subject $c.AppName -ConfigDir $c.ConfigDir
	if( -not $c.Tenant -and -not $own ) { Write-Host "No tenant to remove this machine from: this script set up none of those in $( $c.ConfigFile ). Name one with -Tenant."; return }

	Connect-Azure -FirstTenant ( @( $c.Tenant ) + @( $own ) | Select-Object -First 1 ) -UseDeviceAuthentication:$c.UseDeviceAuthentication
	$tenants = if( $c.Tenant ) { @( $c.Tenant | ForEach-Object { Resolve-TenantId $_ -UseDeviceAuthentication:$c.UseDeviceAuthentication } | Select-Object -Unique ) } else { $own }

	$states = @( foreach( $tenantId in $tenants )
		{
			Use-AzTenant -TenantId $tenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
			$state = Get-TenantState -TenantId $tenantId -AppName $c.AppName -Settings $original -Own ( $tenantId -in $own )
			$state.Changes = [pscustomobject]@{ Add = @(); Remove = @( $state.Assignments ) }
			$state
		} )
	$unseen = @( $states | Where-Object Managed | ForEach-Object Unseen )
	if( $unseen )
	{
		throw ( "Your account can't see $( ( $unseen | ForEach-Object Name ) -join ', ' ), so deleting the app would leave its role assignments there behind. Nothing has been changed. " +
			'Activate your role there if you have one through PIM. If the servers have been deleted, run this without -Remove first and say no to keeping them.' )
	}
	Assert-RoleAssignmentRight -State $states -UseDeviceAuthentication:$c.UseDeviceAuthentication

	$references = @( Get-DirectoryList $original | Where-Object { ( Get-DirectoryId $_ ) -in $own } | ForEach-Object { Get-DirectoryCertificateReference $_ } )
	$certificate = Find-CurrentCertificate -Reference $references -Subject $c.AppName -ConfigDir $c.ConfigDir
	$settings = $original
	foreach( $state in ( $states | Where-Object Managed ) )
	{
		$settings = Merge-DirectoryConfiguration -Settings $settings -TenantId $state.TenantId -ClientId $null -Server @() -Certificate $null
	}
	$remaining = @( Get-DirectoryList $settings ).Count
	$stillUsed = [bool]( $certificate -and ( Test-CertificateReferenced $settings $certificate.Reference ) )

	$plan = Get-RemovalPlan -Tenant @( $states | ForEach-Object { [pscustomobject]@{ TenantId = $_.TenantId; AppId = $( if( $_.App ) { $_.App.AppId } ); Assignments = @( $_.Assignments ) } } ) `
		-RemainingDirectoryCount $remaining -CertificateStillUsed $stillUsed -HasCertificate ( [bool] $certificate ) -SkipInstall:$c.SkipInstall

	Write-Host ''
	Write-Host 'This removes:'
	foreach( $step in $plan )
	{
		switch( $step.Step )
		{
			'RoleAssignment' { Write-Host "  $script:RoleName on $( Format-Scope $step.Target.Scope )" }
			'App' { Write-Host "  the app $( $step.Target ) in tenant $( $step.TenantId )" }
			'Configuration' { Write-Host "  those tenants from $( $c.ConfigFile ), where this script set them up (others stay)" }
			'Install' { Write-Host '  nothing of the service: it is reinstalled with the remaining tenants' }
			'Uninstall' { Write-Host '  the service, since no tenants remain' }
			'Certificate' { Write-Host "  the certificate $( $certificate.Thumbprint ) ($( $certificate.Location ))" }
		}
	}
	Write-Host "The firewall rule '$( $c.MachineName ) dynamic update' stays on each server: delete it there if this machine no longer needs access."
	if( -not ( Read-YesNo 'Go ahead?' -Default $false ) ) { Write-Host 'Nothing changed.'; return }

	$failed = $false
	foreach( $step in $plan )
	{
		switch( $step.Step )
		{
			'RoleAssignment'
			{
				Use-AzTenant -TenantId $step.TenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
				Remove-RoleAssignmentById -Id $step.Target.Id
				Write-Host "Removed $script:RoleName on $( Format-Scope $step.Target.Scope )."
			}
			'App'
			{
				Use-AzTenant -TenantId $step.TenantId -UseDeviceAuthentication:$c.UseDeviceAuthentication
				$app = Get-AzADApplication -ApplicationId $step.Target
				Remove-AzADApplication -ObjectId $app.Id
				Write-Host "Deleted the app $( $step.Target ) in tenant $( $step.TenantId )."
			}
			'Configuration'
			{
				if( Test-SettingsEqual $original $settings ) { Write-Host "$( $c.ConfigFile ) has nothing to remove." }
				else
				{
					if( $file.HasComments ) { Write-Host "Note: $( $c.ConfigFile ) has comments; the rewritten file doesn't keep them (the backup does)." }
					$backup = Write-MachineSetting -Path $c.ConfigFile -Settings $settings
					Write-Host "Wrote $( $c.ConfigFile )$( if( $backup ) { " (backup: $backup)" } )."
				}
			}
			{ $_ -in 'Install', 'Uninstall' }
			{
				$verb = $step.Step.ToLowerInvariant()
				$exit = Invoke-ProgramCommand $c.ProgramPath ( Get-ServiceArgument $verb -ConfigDir $c.ConfigDir -ServiceName $c.ServiceNameArgument -ServiceAccount $c.ServiceAccount )
				if( $exit -ne 0 )
				{
					$failed = $true
					Write-Warning "$verb failed (exit code $exit). The certificate is kept; fix the problem and run this again."
				}
			}
			'Certificate' { if( -not $failed ) { Remove-MachineCertificate $certificate } }
		}
	}
	Write-Host ''
	Write-Host 'Done.'
}

function Find-Program {
	<# The updater: the one named, else beside this script, else the installed service's. #>
	[OutputType( [string] )]
	param( [string] $ProgramPath, [AllowNull()] [AllowEmptyString()] [string] $ServiceDefinition )
	if( $ProgramPath ) { return $ProgramPath }
	$beside = Join-Path $PSScriptRoot ( 'DynamicFirewallUpdater' + $( if( $IsWindows ) { '.exe' } else { '' } ) )
	if( -not ( Test-Path -LiteralPath $beside ) -and $ServiceDefinition -match '(?m)^(?:ExecStart=)?"?([^"\r\n]*?DynamicFirewallUpdater(?:\.exe)?)"?(?:\s|$)' -and ( Test-Path -LiteralPath $Matches[1] ) ) { return $Matches[1] }
	$beside
}

function Invoke-Main {
	param(
		[string] $ConfigDir,
		[string] $ServiceName,
		[string] $ServiceAccount,
		[switch] $UseDeviceAuthentication,
		[string[]] $Tenant,
		[switch] $RenewCertificate,
		[switch] $Remove,
		[switch] $SkipInstall,
		[string] $ProgramPath
	)
	$service = if( $ServiceName ) { $ServiceName } else { Get-DefaultServiceName }
	$definition = Get-ServiceDefinition $service
	$program = Find-Program -ProgramPath $ProgramPath -ServiceDefinition $definition
	Assert-Prerequisite -Program $program -SkipInstall:$SkipInstall

	$dir = [IO.Path]::GetFullPath( $( if( $ConfigDir ) { $ConfigDir } else { Get-DefaultConfigDir -ServiceDefinition $definition } ) )
	if( -not ( Test-Path -LiteralPath $dir ) ) { $null = New-Item -ItemType Directory -Path $dir }
	$machine = [Environment]::MachineName

	$context = [pscustomobject]@{
		ConfigDir               = $dir
		ConfigFile              = Join-Path $dir "appsettings.$machine.json"
		MachineName             = $machine
		AppName                 = Get-MachineAppName -MachineName $machine
		ProgramPath             = $program
		ServiceName             = $service
		ServiceNameArgument     = $ServiceName
		ServiceAccount          = $ServiceAccount
		Tenant                  = @( $Tenant | Where-Object { $_ } )
		UseDeviceAuthentication = [bool] $UseDeviceAuthentication
		RenewCertificate        = [bool] $RenewCertificate
		SkipInstall             = [bool] $SkipInstall
	}
	Write-Host "Configuration: $( $context.ConfigFile )"
	if( $Remove ) { Invoke-Removal $context } else { Invoke-Setup $context }
}

#endregion

# Dot-sourced (by the tests), only the functions are defined
if( $MyInvocation.InvocationName -ne '.' ) { Invoke-Main @PSBoundParameters }
