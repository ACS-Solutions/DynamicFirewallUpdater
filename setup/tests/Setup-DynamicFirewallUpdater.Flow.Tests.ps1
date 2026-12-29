#Requires -Version 7.4
# Whole runs of the setup script (#20) against a simulated Azure: tenant t1 with three SQL servers, and tenant t2,
# standing for one configured by hand, with one. The prompts are answered from a queue and the program is a stand-in
# that records what it was asked to do. Linux only: on Windows the script makes the certificate in LocalMachine\My,
# which a test shouldn't touch.
#   Invoke-Pester -Path setup/tests
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares BeforeAll variables with the It blocks' )]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSAvoidGlobalVars', '', Justification = 'The simulated Azure is global so that the stubs, called from the script, see it' )]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSReviewUnusedParameter', '', Justification = 'The stubs take the parameters the script passes, as the real cmdlets do' )]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute( 'PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Stubs' )]
param()

Describe 'A whole run, against a simulated Azure' -Skip:( -not $IsLinux ) {
	BeforeAll {
		. ( Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'Setup-DynamicFirewallUpdater.ps1' )

		$t1 = '11111111-1111-1111-1111-111111111111'
		$t2 = '22222222-2222-2222-2222-222222222222'
		$global:SimulatedAzure = @{
			Tenant      = $t1
			Visited     = [System.Collections.Generic.HashSet[string]]::new()
			Servers     = @{ s1 = @( 'alpha', 'beta', 'gamma' ); s2 = @( 'client' ); s9 = @( 'delegated' ) }
			Hidden      = @()
			Apps        = [System.Collections.Generic.List[object]]::new()
			Assignments = [System.Collections.Generic.List[object]]::new()
			Allowed     = $true
			Log         = [System.Collections.Generic.List[string]]::new()
			Answers     = [System.Collections.Generic.Queue[string]]::new()
		}

		function global:Connect-AzAccount( [string] $Tenant, [switch] $UseDeviceAuthentication ) { if( $Tenant ) { $global:SimulatedAzure.Tenant = $Tenant; $null = $global:SimulatedAzure.Visited.Add( $Tenant ) } }
		function global:Set-AzContext( [string] $Tenant ) { $global:SimulatedAzure.Tenant = $Tenant; $null = $global:SimulatedAzure.Visited.Add( $Tenant ) }
		function global:Get-AzContext { [pscustomobject]@{ Tenant = [pscustomobject]@{ Id = $global:SimulatedAzure.Tenant } } }
		function global:Get-AzTenant
		{
			[pscustomobject]@{ Id = '11111111-1111-1111-1111-111111111111'; Name = 'A tenant'; DefaultDomain = 'a.example' }
			[pscustomobject]@{ Id = '22222222-2222-2222-2222-222222222222'; Name = 'B tenant'; DefaultDomain = 'b.example' }
		}
		function global:Get-AzSubscription( [string] $TenantId )
		{
			if( $TenantId -like '1*' )
			{
				[pscustomobject]@{ Id = 's1'; Name = 'One'; State = 'Enabled'; HomeTenantId = $TenantId }
				[pscustomobject]@{ Id = 's9'; Name = 'Delegated'; State = 'Enabled'; HomeTenantId = 'another-tenant' }
			}
			else { [pscustomobject]@{ Id = 's2'; Name = 'Two'; State = 'Enabled'; HomeTenantId = $TenantId } }
		}

		function global:Invoke-AzRestMethod( [string] $Method, [string] $Path, [string] $Uri, [string] $Payload )
		{
			$azure = $global:SimulatedAzure
			$route = ( $Path -split '\?' )[0]
			$body = switch -regex ( "$Method $route" )
			{
				'^GET /subscriptions/([^/]+)/providers/Microsoft\.Sql/servers$' {
					$subscription = $Matches[1]
					@{ value = @( $azure.Servers[$subscription] | Where-Object { $_ -notin $azure.Hidden } | ForEach-Object { @{ id = "/subscriptions/$subscription/resourceGroups/rg/providers/Microsoft.Sql/servers/$_"; name = $_ } } ) }
				}
				'^GET .*/roleDefinitions$' { @{ value = @( @{ name = 'role-guid' } ) } }
				'^GET /subscriptions/([^/]+)/providers/Microsoft\.Authorization/roleAssignments$' {
					$subscription = $Matches[1]
					$principal = [regex]::Match( [uri]::UnescapeDataString( $Path ), "principalId eq '([^']+)'" ).Groups[1].Value
					@{ value = @( $azure.Assignments | Where-Object { $_.PrincipalId -eq $principal -and $_.Scope -like "/subscriptions/$subscription/*" } | ForEach-Object {
								@{ id = $_.Id; properties = @{ scope = $_.Scope; roleDefinitionId = "/subscriptions/$subscription/providers/Microsoft.Authorization/roleDefinitions/role-guid" } } } ) }
				}
				'^GET .*/providers/Microsoft\.Authorization/permissions$' {
					$actions = if( $azure.Allowed ) { @( '*' ) } else { @( '*/read' ) }
					@{ value = @( @{ actions = $actions; notActions = @() } ) }
				}
				'^PUT (.*)/providers/Microsoft\.Authorization/roleAssignments/[^/]+$' {
					$scope = $Matches[1]
					$principal = ( $Payload | ConvertFrom-Json ).properties.principalId
					$azure.Assignments.Add( [pscustomobject]@{ Id = $route; Scope = $scope; PrincipalId = $principal } )
					$azure.Log.Add( "grant $( ( $scope -split '/' )[-1] )" )
					@{}
				}
				'^DELETE (.*)$' {
					$id = $Matches[1]
					$assignment = $azure.Assignments | Where-Object Id -eq $id
					$null = $azure.Assignments.Remove( $assignment )
					$azure.Log.Add( "revoke $( ( $assignment.Scope -split '/' )[-1] )" )
					@{}
				}
				default { throw "The simulated Azure doesn't know $Method $Path $Uri" }
			}
			[pscustomobject]@{ StatusCode = 200; Content = ( $body | ConvertTo-Json -Depth 10 ) }
		}

		function global:Get-AzADApplication( [string] $DisplayName, [string] $ApplicationId )
		{
			$global:SimulatedAzure.Apps | Where-Object TenantId -eq $global:SimulatedAzure.Tenant | Where-Object { ( $DisplayName -and $_.DisplayName -eq $DisplayName ) -or ( $ApplicationId -and $_.AppId -eq $ApplicationId ) }
		}
		function global:New-AzADApplication( [string] $DisplayName, [string] $SignInAudience, [string] $Note )
		{
			$app = [pscustomobject]@{ TenantId = $global:SimulatedAzure.Tenant; AppId = [guid]::NewGuid().ToString(); Id = "object-$( $global:SimulatedAzure.Apps.Count + 1 )"; DisplayName = $DisplayName; Keys = [System.Collections.Generic.List[object]]::new(); HasPrincipal = $false }
			$global:SimulatedAzure.Apps.Add( $app )
			$global:SimulatedAzure.Log.Add( 'create app' )
			$app
		}
		function global:Remove-AzADApplication( [string] $ObjectId )
		{
			$app = $global:SimulatedAzure.Apps | Where-Object Id -eq $ObjectId
			$null = $global:SimulatedAzure.Apps.Remove( $app )
			$global:SimulatedAzure.Log.Add( 'delete app' )
		}
		function global:Get-AzADServicePrincipal( [string] $ApplicationId )
		{
			$app = $global:SimulatedAzure.Apps | Where-Object { $_.AppId -eq $ApplicationId -and $_.HasPrincipal }
			if( $app ) { [pscustomobject]@{ Id = "principal-of-$ApplicationId"; AppId = $ApplicationId } }
		}
		function global:New-AzADServicePrincipal( [string] $ApplicationId )
		{
			( $global:SimulatedAzure.Apps | Where-Object AppId -eq $ApplicationId ).HasPrincipal = $true
			Get-AzADServicePrincipal -ApplicationId $ApplicationId
		}
		function global:Get-AzADAppCredential( [string] $ApplicationId ) { ( $global:SimulatedAzure.Apps | Where-Object AppId -eq $ApplicationId ).Keys }
		function global:New-AzADAppCredential( [string] $ApplicationId, [string] $CertValue, [datetime] $StartDate, [datetime] $EndDate )
		{
			$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new( [Convert]::FromBase64String( $CertValue ) )
			$app = $global:SimulatedAzure.Apps | Where-Object AppId -eq $ApplicationId
			# As Entra ID does: the thumbprint, as bytes, is the custom key identifier
			$app.Keys.Add( [pscustomobject]@{ KeyId = [guid]::NewGuid().ToString(); Type = 'AsymmetricX509Cert'; CustomKeyIdentifier = $certificate.GetCertHash(); EndDateTime = $EndDate } )
			$global:SimulatedAzure.Log.Add( 'add key' )
		}
		function global:Remove-AzADAppCredential( [string] $ApplicationId, [string] $KeyId )
		{
			$app = $global:SimulatedAzure.Apps | Where-Object AppId -eq $ApplicationId
			$null = $app.Keys.Remove( ( $app.Keys | Where-Object KeyId -eq $KeyId ) )
			$global:SimulatedAzure.Log.Add( 'remove key' )
		}

		Mock Read-Host { if( $global:SimulatedAzure.Answers.Count -eq 0 ) { throw 'The script asked more than the test answered.' }; $global:SimulatedAzure.Answers.Dequeue() }

		# The program: records its command line, and makes or removes the unit file as install and uninstall would
		$configHome = Join-Path $TestDrive 'xdg'
		$unit = Join-Path $configHome 'systemd/user/dynamicfirewallupdater.service'
		$programLog = Join-Path $TestDrive 'program.log'
		$program = Join-Path $TestDrive 'program.sh'
		Set-Content -LiteralPath $program -Value @"
#!/bin/sh
echo "`$*" >> '$programLog'
case "`$1" in
	install) mkdir -p '$( Split-Path $unit )' && touch '$unit' ;;
	uninstall) rm -f '$unit' ;;
esac
"@
		chmod +x $program
		$savedConfigHome = $env:XDG_CONFIG_HOME
		$env:XDG_CONFIG_HOME = $configHome

		$configDir = Join-Path $TestDrive 'config'
		$null = New-Item -ItemType Directory -Path $configDir
		$configFile = Join-Path $configDir 'appsettings.TEST.json'
		# Tenant 2 is there to start with, set up by hand, with a comment and another setting
		Set-Content -LiteralPath $configFile -Value @"
{
	"Schedule": { "IntervalSeconds": 300 }, // slower
	"Azure": { "Directories": [ { "Id": "$t2",
		"ServicePrincipal": { "Id": "99999999-9999-9999-9999-999999999999", "Secret": "s3cret" },
		"Subscriptions": [ { "Id": "s2", "ResourceGroups": [ { "Name": "rg", "SqlServers": [ "client" ] } ] } ] } ] }
}
"@

		function New-RunContext( [switch] $RenewCertificate, [string[]] $Tenant = @() )
		{
			[pscustomobject]@{
				ConfigDir               = $configDir
				ConfigFile              = $configFile
				MachineName             = 'TEST'
				AppName                 = Get-MachineAppName -MachineName 'TEST'
				ProgramPath             = $program
				ServiceName             = 'dynamicfirewallupdater'
				ServiceNameArgument     = $null
				ServiceAccount          = $null
				Tenant                  = $Tenant
				UseDeviceAuthentication = $false
				RenewCertificate        = [bool] $RenewCertificate
				SkipInstall             = $false
			}
		}
		function Send-Answer( [string[]] $Answer ) { foreach( $a in $Answer ) { $global:SimulatedAzure.Answers.Enqueue( $a ) } }
		function Get-Setting { Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json -AsHashtable }
		function Get-Entry( [string] $TenantId ) { ( Get-Setting ).Azure.Directories | Where-Object Id -eq $TenantId }
		function Get-Listed( [string] $TenantId ) { @( Get-DirectoryServer ( Get-Entry $TenantId ) | ForEach-Object Name | Sort-Object ) }
		function Get-ProgramRun { if( Test-Path -LiteralPath $programLog ) { @( Get-Content -LiteralPath $programLog ) } else { @() } }
		function Get-Granted { @( $global:SimulatedAzure.Assignments | ForEach-Object { ( $_.Scope -split '/' )[-1] } | Sort-Object ) }
		function Get-Pem { @( Get-ChildItem -LiteralPath $configDir -Filter 'dfu-*.pem' ) }
	}

	AfterAll {
		$env:XDG_CONFIG_HOME = $savedConfigHome
		foreach( $name in 'Connect-AzAccount', 'Set-AzContext', 'Get-AzContext', 'Get-AzTenant', 'Get-AzSubscription', 'Invoke-AzRestMethod',
			'Get-AzADApplication', 'New-AzADApplication', 'Remove-AzADApplication', 'Get-AzADServicePrincipal', 'New-AzADServicePrincipal',
			'Get-AzADAppCredential', 'New-AzADAppCredential', 'Remove-AzADAppCredential' )
		{
			Remove-Item -LiteralPath "Function:\$name" -ErrorAction SilentlyContinue
		}
		Remove-Variable -Name SimulatedAzure -Scope Global -ErrorAction SilentlyContinue
	}

	BeforeEach { $global:SimulatedAzure.Log.Clear(); $global:SimulatedAzure.Visited.Clear(); $global:SimulatedAzure.Tenant = $t1 }
	AfterEach { $global:SimulatedAzure.Answers.Count | Should -Be 0 -Because 'every answer should have been asked for' }

	It 'stops before creating anything when the account may not grant roles' {
		$global:SimulatedAzure.Allowed = $false
		$before = Get-Content -LiteralPath $configFile -Raw
		try
		{
			Send-Answer '1', '', '1'
			{ Invoke-Setup ( New-RunContext ) 6> $null } | Should -Throw "*can't do all of this*"
		}
		finally { $global:SimulatedAzure.Allowed = $true }
		$global:SimulatedAzure.Apps.Count | Should -Be 0
		Get-Pem | Should -BeNullOrEmpty
		Get-Content -LiteralPath $configFile -Raw | Should -Be $before
	}

	It 'sets up the chosen servers, and never visits a tenant configured by hand' {
		Send-Answer '1', '', '1,2'
		$output = Invoke-Setup ( New-RunContext ) 6>&1 | Out-String

		$global:SimulatedAzure.Visited | Should -Not -Contain $t2
		$global:SimulatedAzure.Apps.Count | Should -Be 1
		$app = $global:SimulatedAzure.Apps[0]
		$app.DisplayName | Should -Be 'Dynamic Firewall Updater (TEST)'
		$app.Keys.Count | Should -Be 1
		Get-Granted | Should -Be @( 'alpha', 'beta' )
		Get-Listed $t1 | Should -Be @( 'alpha', 'beta' )
		( Get-Entry $t1 ).ServicePrincipal.Id | Should -Be $app.AppId
		( Get-Entry $t1 ).ServicePrincipal.CertificatePath | Should -Be ( Get-Pem )[0].FullName
		( Get-Pem )[0].UnixFileMode | Should -Be ( [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite )

		( Get-Entry $t2 ).ServicePrincipal.Secret | Should -Be 's3cret'
		( Get-Setting ).Schedule.IntervalSeconds | Should -Be 300
		$output | Should -Match 'has comments'
		$output | Should -Match 'Skipping rg/delegated .*Azure Lighthouse'
		$output | Should -Not -Match 's3cret'
		@( Get-ChildItem -LiteralPath $configDir -Filter '*.bak' ) | Should -HaveCount 1
		Get-ProgramRun | Should -Be @( "install --config $configDir" )
	}

	It 'changes nothing when run again with nothing changed' {
		$before = Get-Content -LiteralPath $configFile -Raw
		Send-Answer '', ''
		Invoke-Setup ( New-RunContext ) 6> $null

		Get-Content -LiteralPath $configFile -Raw | Should -Be $before
		@( Get-ChildItem -LiteralPath $configDir -Filter '*.bak' ) | Should -HaveCount 1
		$global:SimulatedAzure.Log | Should -BeNullOrEmpty
		$global:SimulatedAzure.Visited | Should -Not -Contain $t2
		Get-ProgramRun | Should -HaveCount 1
	}

	It 'removes a deselected server and its role assignment, and adds a newly chosen one' {
		Send-Answer '', '2,3'
		Invoke-Setup ( New-RunContext ) 6> $null

		Get-Granted | Should -Be @( 'beta', 'gamma' )
		Get-Listed $t1 | Should -Be @( 'beta', 'gamma' )
		Get-ProgramRun | Should -HaveCount 2
	}

	It 'keeps a configured server the account cannot see, and its role, when told to' {
		$global:SimulatedAzure.Hidden = @( 'gamma' )
		try
		{
			Send-Answer '', 'y', ''
			Invoke-Setup ( New-RunContext ) 6> $null
			Get-Listed $t1 | Should -Be @( 'beta', 'gamma' )
			Get-Granted | Should -Be @( 'beta', 'gamma' )
			$global:SimulatedAzure.Log | Should -BeNullOrEmpty
			{ Invoke-Removal ( New-RunContext ) 6> $null } | Should -Throw "*can't see gamma*"
		}
		finally { $global:SimulatedAzure.Hidden = @() }
		$global:SimulatedAzure.Apps.Count | Should -Be 1
	}

	It 'leaves a tenant configured by hand alone when the switch is declined' {
		$before = Get-Content -LiteralPath $configFile -Raw
		Send-Answer '2', '', '', 'n'
		Invoke-Setup ( New-RunContext ) 6> $null

		Get-Content -LiteralPath $configFile -Raw | Should -Be $before
		$global:SimulatedAzure.Log | Should -BeNullOrEmpty
	}

	It 'switches a tenant configured by hand to its own app and the same certificate, when asked' {
		Send-Answer '2', '', '', 'y', ''
		Invoke-Setup ( New-RunContext ) 6> $null

		$app = $global:SimulatedAzure.Apps | Where-Object TenantId -eq $t2
		@( ( Get-Setting ).Azure.Directories ) | Should -HaveCount 2
		$entry = Get-Entry $t2
		$entry.ServicePrincipal.Id | Should -Be $app.AppId
		$entry.ServicePrincipal.ContainsKey( 'Secret' ) | Should -BeFalse
		$entry.ServicePrincipal.CertificatePath | Should -Be ( Get-Entry $t1 ).ServicePrincipal.CertificatePath
		Get-Granted | Should -Be @( 'beta', 'client', 'gamma' )
	}

	It 'renews the certificate in every tenant, leaving each app with only the new key' {
		$old = ( Get-Pem )[0].FullName
		Send-Answer '', '', ''
		Invoke-Setup ( New-RunContext -RenewCertificate ) 6> $null

		$pem = Get-Pem
		$pem | Should -HaveCount 1
		$pem[0].FullName | Should -Not -Be $old
		$new = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile( $pem[0].FullName )
		foreach( $app in $global:SimulatedAzure.Apps )
		{
			$app.Keys | Should -HaveCount 1
			[Convert]::ToHexString( $app.Keys[0].CustomKeyIdentifier ) | Should -Be $new.Thumbprint
		}
		foreach( $t in $t1, $t2 ) { ( Get-Entry $t ).ServicePrincipal.CertificatePath | Should -Be $pem[0].FullName }
		# The new keys go on before the service restarts; the old ones come off after
		$global:SimulatedAzure.Log | Should -Be @( 'add key', 'add key', 'remove key', 'remove key' )
		( Get-ProgramRun )[-1] | Should -Be "install --config $configDir"
	}

	It 'removes one tenant with -Remove -Tenant, keeping the certificate the other uses' {
		Send-Answer 'y'
		Invoke-Removal ( New-RunContext -Tenant $t2 ) 6> $null

		$global:SimulatedAzure.Log | Should -Be @( 'revoke client', 'delete app' )
		Get-Entry $t2 | Should -BeNullOrEmpty
		Get-Listed $t1 | Should -Be @( 'beta', 'gamma' )
		Get-Pem | Should -HaveCount 1
		( Get-ProgramRun )[-1] | Should -Be "install --config $configDir"
	}

	It 'changes nothing with -Remove when not confirmed' {
		Send-Answer ''
		Invoke-Removal ( New-RunContext ) 6> $null
		$global:SimulatedAzure.Log | Should -BeNullOrEmpty
	}

	It 'removes everything it made with -Remove, role assignments before the app' {
		Send-Answer 'y'
		Invoke-Removal ( New-RunContext ) 6> $null

		$global:SimulatedAzure.Log | Should -Be @( 'revoke beta', 'revoke gamma', 'delete app' )
		$global:SimulatedAzure.Assignments | Should -BeNullOrEmpty
		$global:SimulatedAzure.Apps | Should -BeNullOrEmpty
		( Get-Setting ).Azure.Directories | Should -BeNullOrEmpty
		( Get-Setting ).Schedule.IntervalSeconds | Should -Be 300
		Get-Pem | Should -BeNullOrEmpty
		( Get-ProgramRun )[-1] | Should -Be 'uninstall'
	}
}
