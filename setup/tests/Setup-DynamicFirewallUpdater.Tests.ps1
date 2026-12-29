#Requires -Version 7.4
# Pester tests for the setup script's own logic (#20). Nothing here signs in to Azure.
#   Invoke-Pester -Path setup/tests
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares BeforeAll and BeforeEach variables with the It blocks' )]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSAvoidUsingPositionalParameters', '', Justification = 'Test fixtures read better positionally' )]
param()

BeforeAll {
	# Dot-sourced, the script defines its functions and runs nothing
	. ( Join-Path $PSScriptRoot '..' 'Setup-DynamicFirewallUpdater.ps1' )

	function New-Server( [string] $SubscriptionId, [string] $ResourceGroup, [string] $Name )
	{
		[pscustomobject]@{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name; Key = ( Get-ServerKey -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name ) }
	}

	function Get-Fixture
	{
		# Tenant t1 in a layout the script wouldn't write itself (servers unsorted), and t2 with a secret
		@'
{
  "Serilog": { "MinimumLevel": "Information" },
  "Azure": {
    "Directories": [
      {
        "Id": "t1",
        "ServicePrincipal": { "Id": "app1", "CertificateThumbprint": "AA AA" },
        "Subscriptions": [ { "Id": "s1", "ResourceGroups": [ { "Name": "rg", "SqlServers": [ "beta", "alpha" ] } ] } ]
      },
      {
        "Id": "t2",
        "ServicePrincipal": { "Id": "app2", "Secret": "s3cret" },
        "Subscriptions": [ { "Id": "s2", "ResourceGroups": [ { "Name": "rg2", "SqlServers": [ "gamma" ] } ] } ]
      }
    ]
  }
}
'@ | ConvertFrom-Json -AsHashtable
	}

	$script:Thumbprint = [ordered]@{ CertificateThumbprint = 'BBBB' }
}

Describe 'Merge-DirectoryConfiguration' {
	BeforeEach { $settings = Get-Fixture }

	It 'keeps the layout of an entry whose servers are unchanged' {
		$servers = @( ( New-Server 's1' 'rg' 'alpha' ), ( New-Server 'S1' 'RG' 'BETA' ) )
		$merged = Merge-DirectoryConfiguration -Settings $settings -TenantId 't1' -ClientId 'app1' -Server $servers -Certificate ( [ordered]@{ CertificateThumbprint = 'AA AA' } )
		Test-SettingsEqual $settings $merged | Should -BeTrue
	}
	It 'replaces the servers and the credential, and nothing else' {
		$merged = Merge-DirectoryConfiguration -Settings $settings -TenantId 't1' -ClientId 'app9' -Server @( ( New-Server 's3' 'z' 'two' ), ( New-Server 's1' 'rg' 'alpha' ), ( New-Server 's3' 'a' 'one' ) ) -Certificate $Thumbprint
		$entry = Find-Directory -Settings $merged -TenantId 't1'
		$entry.ServicePrincipal.Id | Should -Be 'app9'
		$entry.ServicePrincipal.CertificateThumbprint | Should -Be 'BBBB'
		@( Get-DirectoryServer $entry | ForEach-Object Key ) | Should -Be @( 's1/rg/alpha', 's3/a/one', 's3/z/two' )
		( Find-Directory -Settings $merged -TenantId 't2' ).ServicePrincipal.Secret | Should -Be 's3cret'
		$merged.Serilog.MinimumLevel | Should -Be 'Information'
		Test-SettingsEqual $settings ( Get-Fixture ) | Should -BeTrue -Because "the input isn't changed"
	}
	It 'drops the old credential when switching from a secret' {
		$merged = Merge-DirectoryConfiguration -Settings $settings -TenantId 't2' -ClientId 'app9' -Server @( New-Server 's2' 'rg2' 'gamma' ) -Certificate $Thumbprint
		@( ( Find-Directory -Settings $merged -TenantId 't2' ).ServicePrincipal.Keys ) | Should -Be @( 'Id', 'CertificateThumbprint' )
	}
	It 'removes the entry when no servers are left' {
		$merged = Merge-DirectoryConfiguration -Settings $settings -TenantId 't1' -ClientId $null -Server @() -Certificate $null
		@( Get-DirectoryList $merged | ForEach-Object { Get-DirectoryId $_ } ) | Should -Be @( 't2' )
	}
	It 'leaves one entry for a tenant listed twice' {
		$settings.Azure.Directories += ( Get-Fixture ).Azure.Directories[0]
		$merged = Merge-DirectoryConfiguration -Settings $settings -TenantId 't1' -ClientId 'app1' -Server @( New-Server 's1' 'rg' 'alpha' ) -Certificate $Thumbprint
		@( Get-DirectoryList $merged ) | Should -HaveCount 2
	}
	It 'starts an empty file, with lists that stay lists when they hold one item' {
		$merged = Merge-DirectoryConfiguration -Settings ( [ordered]@{} ) -TenantId 't1' -ClientId 'app1' -Server @( New-Server 's1' 'rg' 'alpha' ) -Certificate $Thumbprint
		$merged | ConvertTo-Json -Depth 32 -Compress | Should -Be '{"Azure":{"Directories":[{"Id":"t1","ServicePrincipal":{"Id":"app1","CertificateThumbprint":"BBBB"},"Subscriptions":[{"Id":"s1","ResourceGroups":[{"Name":"rg","SqlServers":["alpha"]}]}]}]}}'
	}
	It 'matches setting names without regard to case, as .NET configuration does' {
		$lower = '{ "azure": { "directories": [ { "id": "T1", "subscriptions": [] } ] } }' | ConvertFrom-Json -AsHashtable
		$merged = Merge-DirectoryConfiguration -Settings $lower -TenantId 't1' -ClientId 'app1' -Server @( New-Server 's1' 'rg' 'alpha' ) -Certificate $Thumbprint
		@( $merged.Keys ) | Should -Be @( 'azure' )
		@( Get-DirectoryList $merged ) | Should -HaveCount 1
	}
}

Describe 'Reading the configuration' {
	It 'knows whether a certificate is still named' {
		Test-CertificateReferenced ( Get-Fixture ) ( [ordered]@{ CertificateThumbprint = 'AAAA' } ) | Should -BeTrue
		Test-CertificateReferenced ( Get-Fixture ) ( [ordered]@{ CertificateThumbprint = 'BBBB' } ) | Should -BeFalse
	}
	It 'spots comments, but not // in a string' {
		Test-JsonHasComment '{ "a": 1 } // note' | Should -BeTrue
		Test-JsonHasComment '{ "a": "https://x" }' | Should -BeFalse
	}
	It 'tells the tenants it set up by their certificate' -Skip:( -not $IsLinux ) {
		$own = New-MachineCertificate -Subject 'Mine' -ConfigDir $TestDrive
		$other = New-MachineCertificate -Subject 'Someone else' -ConfigDir $TestDrive
		$settings = Get-Fixture
		$settings.Azure.Directories[0].ServicePrincipal = @{ Id = 'a'; CertificatePath = $other.Reference.CertificatePath }
		$settings.Azure.Directories[1].ServicePrincipal = @{ Id = 'b'; CertificatePath = Split-Path -Leaf $own.Reference.CertificatePath }
		Get-OwnTenant -Settings $settings -Subject 'Mine' -ConfigDir $TestDrive | Should -Be @( 't2' )
	}
	It 'tells a subscription reached through Lighthouse' {
		Test-DelegatedSubscription ( [pscustomobject]@{ HomeTenantId = 't2' } ) -TenantId 't1' | Should -BeTrue
		Test-DelegatedSubscription ( [pscustomobject]@{ HomeTenantId = 't1' } ) -TenantId 't1' | Should -BeFalse
		Test-DelegatedSubscription ( [pscustomobject]@{ Id = 's' } ) -TenantId 't1' | Should -BeFalse
	}
}

Describe 'ConvertFrom-SelectionText' {
	It 'reads numbers and ranges' {
		$chosen = ConvertFrom-SelectionText '1, 3-5' -Count 6
		$chosen | Should -Be @( 1, 3, 4, 5 )
	}
	It 'sorts and drops repeats' {
		$chosen = ConvertFrom-SelectionText '4 2 2' -Count 6
		$chosen | Should -Be @( 2, 4 )
	}
	It 'means "keep" for an empty answer' {
		ConvertFrom-SelectionText '  ' -Count 3 | Should -BeNullOrEmpty
		$null -eq ( ConvertFrom-SelectionText '' -Count 3 ) | Should -BeTrue
	}
	It 'means "none" for none' {
		$chosen = ConvertFrom-SelectionText 'None' -Count 3
		$null -eq $chosen | Should -BeFalse
		$chosen.Count | Should -Be 0
	}
	It 'refuses <Text>' -TestCases @(
		@{ Text = '4' }, @{ Text = '0' }, @{ Text = '3-2' }, @{ Text = 'x' }, @{ Text = '1-9' }
	) {
		{ ConvertFrom-SelectionText $Text -Count 3 } | Should -Throw
	}
}

Describe 'Test-ActionAllowed' {
	BeforeAll { $write = 'Microsoft.Authorization/roleAssignments/write' }

	It 'allows Owner' {
		Test-ActionAllowed $write @( @{ actions = @( '*' ); notActions = @() } ) | Should -BeTrue
	}
	It 'allows User Access Administrator' {
		Test-ActionAllowed $write @( @{ actions = @( '*/read', 'Microsoft.Authorization/*', 'Microsoft.Support/*' ); notActions = @() } ) | Should -BeTrue
	}
	It 'allows Role Based Access Control Administrator, in any case' {
		Test-ActionAllowed $write @( @{ actions = @( 'Microsoft.Authorization/roleAssignments/Write' ); notActions = @() } ) | Should -BeTrue
	}
	It 'refuses Contributor' {
		$contributor = @{ actions = @( '*' ); notActions = @( 'Microsoft.Authorization/*/Delete', 'Microsoft.Authorization/*/Write', 'Microsoft.Authorization/elevateAccess/Action' ) }
		Test-ActionAllowed $write @( $contributor ) | Should -BeFalse
	}
	It 'refuses Reader' {
		Test-ActionAllowed $write @( @{ actions = @( '*/read' ); notActions = @() } ) | Should -BeFalse
	}
	It "doesn't let one role's notActions take away another's actions" {
		$contributor = @{ actions = @( '*' ); notActions = @( 'Microsoft.Authorization/*/Write' ) }
		$uaa = @{ actions = @( 'Microsoft.Authorization/*' ); notActions = @() }
		Test-ActionAllowed $write @( $contributor, $uaa ) | Should -BeTrue
	}
	It 'refuses with no permissions' { Test-ActionAllowed $write @() | Should -BeFalse }
}

Describe 'Get-CertificateAction' {
	BeforeAll { $now = [datetime]'2026-12-16T12:00:00Z' }
	It 'creates one when there is none' { Get-CertificateAction -NotAfter $null -Now $now | Should -Be 'Create' }
	It 'keeps one with time left' { Get-CertificateAction -NotAfter $now.AddDays( 100 ) -Now $now | Should -Be 'Keep' }
	It 'renews one within 30 days of expiry' { Get-CertificateAction -NotAfter $now.AddDays( 29 ) -Now $now | Should -Be 'Renew' }
	It 'renews an expired one' { Get-CertificateAction -NotAfter $now.AddDays( -1 ) -Now $now | Should -Be 'Renew' }
	It 'renews when asked' { Get-CertificateAction -NotAfter $now.AddDays( 300 ) -Now $now -Renew | Should -Be 'Renew' }
}

Describe 'Matching app credentials to the certificate' {
	BeforeAll {
		$thumbprint = '00112233445566778899AABBCCDDEEFF00112233'
		$notAfter = [datetime]'2027-12-16T12:00:00Z'
		function New-AppKey( $Identifier, $End = [datetime]'2027-01-01T00:00:00Z', $Type = 'AsymmetricX509Cert', $KeyId = 'k' )
		{
			[pscustomobject]@{ CustomKeyIdentifier = $Identifier; EndDateTime = $End; Type = $Type; KeyId = $KeyId }
		}
	}
	It 'matches the thumbprint as bytes' {
		Test-KeyCredentialMatch ( New-AppKey ( [Convert]::FromHexString( $thumbprint ) ) ) -Thumbprint $thumbprint | Should -BeTrue
	}
	It 'matches the thumbprint as hex text, in bytes or a string' {
		Test-KeyCredentialMatch ( New-AppKey ( [Text.Encoding]::UTF8.GetBytes( $thumbprint ) ) ) -Thumbprint $thumbprint.ToLowerInvariant() | Should -BeTrue
		Test-KeyCredentialMatch ( New-AppKey $thumbprint ) -Thumbprint $thumbprint | Should -BeTrue
	}
	It 'matches the thumbprint as base64 text' {
		Test-KeyCredentialMatch ( New-AppKey ( [Convert]::ToBase64String( [Convert]::FromHexString( $thumbprint ) ) ) ) -Thumbprint $thumbprint | Should -BeTrue
	}
	It "doesn't match another certificate" {
		Test-KeyCredentialMatch ( New-AppKey ( [Convert]::FromHexString( 'FF' * 20 ) ) -End $notAfter ) -Thumbprint $thumbprint -NotAfter $notAfter | Should -BeFalse
	}
	It 'falls back to the end date without an identifier' {
		Test-KeyCredentialMatch ( New-AppKey $null -End $notAfter ) -Thumbprint $thumbprint -NotAfter $notAfter | Should -BeTrue
		Test-KeyCredentialMatch ( New-AppKey $null -End $notAfter.AddDays( 1 ) ) -Thumbprint $thumbprint -NotAfter $notAfter | Should -BeFalse
	}
	It 'finds the stale certificate credentials only' {
		$keys = @(
			New-AppKey ( [Convert]::FromHexString( $thumbprint ) ) -KeyId 'current'
			New-AppKey ( [Convert]::FromHexString( 'FF' * 20 ) ) -KeyId 'old'
			New-AppKey $null -Type 'Symmetric' -KeyId 'other'
		)
		$stale = Get-StaleCredential -AppKey $keys -Thumbprint $thumbprint -NotAfter $notAfter
		@( $stale | ForEach-Object KeyId ) | Should -Be @( 'old' )
	}
}

Describe 'Get-RoleAssignmentChange' {
	It 'adds what is missing and removes what is no longer wanted' {
		$current = @(
			[pscustomobject]@{ Id = 'a1'; Scope = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/app' }
			[pscustomobject]@{ Id = 'a2'; Scope = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/old' }
		)
		$desired = @(
			'/subscriptions/s/resourceGroups/RG/providers/Microsoft.Sql/servers/app'
			'/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/new'
		)
		$changes = Get-RoleAssignmentChange -Current $current -DesiredScope $desired
		$changes.Add | Should -Be @( '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/new' )
		@( $changes.Remove | ForEach-Object Id ) | Should -Be @( 'a2' )
	}
	It 'changes nothing when they match' {
		$current = @( [pscustomobject]@{ Id = 'a1'; Scope = '/x/app' } )
		$changes = Get-RoleAssignmentChange -Current $current -DesiredScope @( '/x/app' )
		$changes.Add.Count | Should -Be 0
		$changes.Remove.Count | Should -Be 0
	}
}

Describe 'Get-RemovalPlan' {
	BeforeAll {
		$tenants = @(
			[pscustomobject]@{ TenantId = 't1'; AppId = 'app1'; Assignments = @( [pscustomobject]@{ Id = 'r1'; Scope = '/s1' }, [pscustomobject]@{ Id = 'r2'; Scope = '/s2' } ) }
			[pscustomobject]@{ TenantId = 't2'; AppId = $null; Assignments = @() }
		)
	}
	It 'removes role assignments before the app, then the configuration, the service and the certificate' {
		$plan = Get-RemovalPlan -Tenant $tenants -RemainingDirectoryCount 0 -CertificateStillUsed $false -HasCertificate $true
		@( $plan | ForEach-Object Step ) | Should -Be @( 'RoleAssignment', 'RoleAssignment', 'App', 'Configuration', 'Uninstall', 'Certificate' )
		@( $plan | Where-Object Step -eq 'RoleAssignment' | ForEach-Object { $_.Target.Id } ) | Should -Be @( 'r1', 'r2' )
	}
	It 'reinstalls when tenants remain, and keeps a certificate still in use' {
		$plan = Get-RemovalPlan -Tenant $tenants -RemainingDirectoryCount 1 -CertificateStillUsed $true -HasCertificate $true
		@( $plan | ForEach-Object Step ) | Should -Be @( 'RoleAssignment', 'RoleAssignment', 'App', 'Configuration', 'Install' )
	}
	It 'leaves the service and the certificate alone with -SkipInstall' {
		$plan = Get-RemovalPlan -Tenant $tenants -RemainingDirectoryCount 0 -CertificateStillUsed $false -HasCertificate $true -SkipInstall
		@( $plan | ForEach-Object Step ) | Should -Be @( 'RoleAssignment', 'RoleAssignment', 'App', 'Configuration' )
	}
}

Describe 'The configuration file' {
	It 'is written and read back, with a backup of the old one' {
		$path = Join-Path $TestDrive 'appsettings.TEST.json'
		Set-Content -LiteralPath $path -Value '{ // a comment
  "Azure": { "Directories": [] } }'
		$file = Read-MachineSetting $path
		$file.Exists | Should -BeTrue
		$file.HasComments | Should -BeTrue

		$merged = Merge-DirectoryConfiguration -Settings $file.Settings -TenantId 't1' -ClientId 'app1' -Server @( New-Server 's1' 'rg' 'alpha' ) -Certificate $Thumbprint
		$backup = Write-MachineSetting -Path $path -Settings $merged -Now ( [datetime]'2026-12-16T12:34:56' )
		$backup | Should -Be "$path.20261216-123456.bak"
		Get-Content -LiteralPath $backup -Raw | Should -Match 'a comment'

		$again = Read-MachineSetting $path
		$again.HasComments | Should -BeFalse
		Test-SettingsEqual $merged $again.Settings | Should -BeTrue
	}
	It "doesn't overwrite a backup made in the same second" {
		$path = Join-Path $TestDrive 'appsettings.TWICE.json'
		Set-Content -LiteralPath $path -Value '{ "first": 1 }'
		$now = [datetime]'2026-12-16T12:34:56'
		$first = Write-MachineSetting -Path $path -Settings ( [ordered]@{ second = 2 } ) -Now $now
		$second = Write-MachineSetting -Path $path -Settings ( [ordered]@{ third = 3 } ) -Now $now
		$second | Should -Be "$path.20261216-123456-2.bak"
		Get-Content -LiteralPath $first -Raw | Should -Match 'first'
		Get-Content -LiteralPath $second -Raw | Should -Match 'second'
	}
	It 'is new and readable only by its owner on Linux' -Skip:( -not $IsLinux ) {
		$path = Join-Path $TestDrive 'appsettings.NEW.json'
		$backup = Write-MachineSetting -Path $path -Settings ( [ordered]@{ Azure = [ordered]@{ Directories = @() } } )
		$backup | Should -BeNullOrEmpty
		( Get-Item -LiteralPath $path ).UnixFileMode | Should -Be ( [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite )
	}
	It 'reads as empty when missing' {
		$file = Read-MachineSetting ( Join-Path $TestDrive 'missing.json' )
		$file.Exists | Should -BeFalse
		$file.Settings.Count | Should -Be 0
	}
}

Describe 'The certificate on Linux' -Skip:( -not $IsLinux ) {
	It 'is a PEM file of certificate and key, mode 0600, valid for a year' {
		$certificate = New-MachineCertificate -Subject 'Dynamic Firewall Updater (TEST)' -ConfigDir $TestDrive
		$path = $certificate.Reference['CertificatePath']
		Split-Path -Leaf $path | Should -Be ( 'dfu-{0}.pem' -f $certificate.Thumbprint.Substring( 0, 8 ).ToLowerInvariant() )
		( Get-Item -LiteralPath $path ).UnixFileMode | Should -Be ( [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite )

		$loaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile( $path )
		$loaded.HasPrivateKey | Should -BeTrue
		$loaded.Thumbprint | Should -Be $certificate.Thumbprint
		$loaded.Subject | Should -Be 'CN=Dynamic Firewall Updater (TEST)'
		[System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey( $loaded ).ExportParameters( $false ).Modulus.Length * 8 | Should -Be 2048
		( $loaded.NotAfter - ( Get-Date ) ).TotalDays | Should -BeGreaterThan 360
	}
	It 'is found again, newest first, without the configuration naming it' {
		$dir = Join-Path $TestDrive 'find'
		$null = New-Item -ItemType Directory -Path $dir
		$first = New-MachineCertificate -Subject 'X' -ConfigDir $dir
		$found = Find-CurrentCertificate -Reference @() -Subject 'X' -ConfigDir $dir
		$found.Thumbprint | Should -Be $first.Thumbprint
		$byReference = Find-CurrentCertificate -Reference @( $first.Reference ) -Subject 'X' -ConfigDir $TestDrive
		$byReference.Thumbprint | Should -Be $first.Thumbprint
	}
	It 'is removed' {
		$certificate = New-MachineCertificate -Subject 'Y' -ConfigDir $TestDrive
		Remove-MachineCertificate $certificate 6> $null
		Test-Path -LiteralPath $certificate.Reference['CertificatePath'] | Should -BeFalse
	}
}

Describe 'The service command line' {
	It 'installs with the configuration folder, and the name and account only when given' {
		$arguments = Get-ServiceArgument 'install' -ConfigDir '/c'
		$arguments | Should -Be @( 'install', '--config', '/c' )
		$arguments = Get-ServiceArgument 'install' -ConfigDir 'C:\c' -ServiceName 'P' -ServiceAccount 'LocalService'
		$arguments | Should -Be @( 'install', '--name', 'P', '--config', 'C:\c', '--account', 'LocalService' )
		$arguments = Get-ServiceArgument 'uninstall' -ConfigDir '/c' -ServiceName 'p'
		$arguments | Should -Be @( 'uninstall', '--name', 'p' )
	}
	It 'shortens a server scope for messages' {
		Format-Scope '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/app' | Should -Be 'rg/app'
		Format-Scope '/subscriptions/s' | Should -Be '/subscriptions/s'
	}
	It 'finds the configuration folder an installed service uses' {
		Get-ServiceConfigDir 'C:\Tools\DynamicFirewallUpdater.exe --config C:\ProgramData\DynamicFirewallUpdater\config' | Should -Be 'C:\ProgramData\DynamicFirewallUpdater\config'
		Get-ServiceConfigDir '"C:\Program Files\x\DynamicFirewallUpdater.exe" --config "C:\Program Files\x\config"' | Should -Be 'C:\Program Files\x\config'
		Get-ServiceConfigDir "[Service]`nExecStart=/opt/dfu/DynamicFirewallUpdater`nEnvironment=`"DFU_CONFIG_DIR=/home/me/50%% off`"`nRestart=on-failure`n" | Should -Be '/home/me/50% off'
		Get-ServiceConfigDir '' | Should -BeNullOrEmpty
	}
	It 'finds the program from the installed service when it is not beside the script' {
		$installed = Join-Path $TestDrive 'DynamicFirewallUpdater'
		Set-Content -LiteralPath $installed -Value ''
		Find-Program -ServiceDefinition "[Service]`nExecStart=$installed`nType=notify`n" | Should -Be $installed
		Find-Program -ProgramPath '/given' -ServiceDefinition "ExecStart=$installed" | Should -Be '/given'
	}
	It 'names the app for the machine' {
		Get-MachineAppName -MachineName 'SQUIBBLE' | Should -Be 'Dynamic Firewall Updater (SQUIBBLE)'
	}
}
