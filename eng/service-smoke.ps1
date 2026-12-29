# Smoke test of "install" as a Windows service (#19), for a throwaway machine such as a CI runner: run elevated,
# it installs, kills and uninstalls a service.
#
# The configuration names a tenant that doesn't exist, so every check fails to sign in. That's enough: it shows the
# service running its checks, logging the failure to the Event Log and its file log, and staying up. The certificate
# is made as Setup-DynamicFirewallUpdater.ps1 makes one, so the check also shows install let the service's
# virtual account use its private key: without that, the failure would say so before any sign-in.
$ErrorActionPreference = 'Stop'

$name = 'DfuSmoke'
$source = 'DynamicFirewallUpdater'
$root = Split-Path -Parent $PSScriptRoot
# Not under the user profile or %TEMP%: install refuses those
$work = 'C:\dfu-smoke'
$exe = Join-Path $work 'bin\DynamicFirewallUpdater.exe'
$tenant = [guid]::NewGuid()
$logs = Join-Path $env:ProgramData 'DynamicFirewallUpdater\logs'

function Step( $text ) { Write-Host ''; Write-Host "== $text" }
function Fail( $text ) {
	Write-Host "FAILED: $text"
	sc.exe query $name
	Get-EventLog -LogName Application -Source $source -Newest 20 -ErrorAction SilentlyContinue | Format-List TimeGenerated, EntryType, Message
	Get-ChildItem $logs -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Tail 20 }
	exit 1
}
function ServicePid { (Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId }
function DirectoryWarnings { @( Get-EventLog -LogName Application -Source $source -EntryType Warning -Newest 50 -ErrorAction SilentlyContinue | Where-Object Message -match "Directory $tenant" ) }

if( Test-Path $work ) { Remove-Item $work -Recurse -Force }

Step 'Publish'
dotnet publish (Join-Path $root 'DynamicFirewallUpdater\DynamicFirewallUpdater.csproj') --configuration Release `
	--runtime win-x64 --self-contained false --output (Join-Path $work 'bin') --verbosity quiet
if( $LASTEXITCODE -ne 0 ) { Fail 'publish' }

Step 'A certificate in the machine store, as the setup script makes it'
$cert = New-SelfSignedCertificate -Subject 'CN=dfu smoke' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable `
	-Provider 'Microsoft Software Key Storage Provider' -KeyUsage DigitalSignature `
	-KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter ( Get-Date ).AddDays( 1 )

# Named as on a real machine, not as in the old XML: install finds it by what it runs (#19)
Step 'An old scheduled task that runs the program, which install should offer to delete'
Register-ScheduledTask -TaskPath '\ACS Solutions\' -TaskName 'Update Azure SQL Server Firewalls' `
	-Action ( New-ScheduledTaskAction -Execute 'DynamicFirewallUpdater.exe' -WorkingDirectory ( Join-Path $work 'bin' ) ) -Force | Out-Null

$config = Join-Path $work 'config'
New-Item -ItemType Directory $config | Out-Null
$settings = Join-Path $config "appsettings.$([Environment]::MachineName).json"
@"
{ "Azure": { "Directories": [ { "Id": "$tenant",
  "ServicePrincipal": { "Id": "22222222-2222-2222-2222-222222222222", "CertificateThumbprint": "$($cert.Thumbprint)" },
  "Subscriptions": [ { "Id": "33333333-3333-3333-3333-333333333333",
    "ResourceGroups": [ { "Name": "rg", "SqlServers": [ "smoke" ] } ] } ] } ] } }
"@ | Set-Content -Encoding utf8 $settings

Step 'install'
# Standard input redirected: no prompts, so the scheduled task is left in place and named
$output = '' | & $exe install --name $name --config $config | Out-String
Write-Host $output
if( $LASTEXITCODE -ne 0 ) { Fail "install exited $LASTEXITCODE" }
if( $output -notmatch "can use the private key of certificate $($cert.Thumbprint)" ) { Fail 'install didn''t grant the certificate''s key' }
if( $output -notmatch 'Update Azure SQL Server Firewalls runs this program' ) { Fail 'install didn''t find the old scheduled task' }
$service = Get-Service $name -ErrorAction SilentlyContinue
if( $service.Status -ne 'Running' ) { Fail "not running after install: $($service.Status)" }
$cim = Get-CimInstance Win32_Service -Filter "Name='$name'"
if( $cim.StartName -ne "NT SERVICE\$name" ) { Fail "runs as $($cim.StartName), not its virtual account" }
if( $cim.StartMode -ne 'Auto' -or -not $cim.DelayedAutoStart ) { Fail "start mode $($cim.StartMode), delayed $($cim.DelayedAutoStart)" }
sc.exe qfailure $name
$flag = sc.exe qfailureflag $name | Out-String
if( $flag -notmatch 'TRUE' ) { Fail 'failure actions for stops with errors are off' }

Step 'The first check runs, uses the certificate, fails to sign in, and is logged'
for( $i = 0; $i -lt 40 -and ( DirectoryWarnings ).Count -eq 0; $i++ ) { Start-Sleep -Seconds 1 }
$warning = ( DirectoryWarnings | Select-Object -First 1 ).Message
if( -not $warning ) { Fail 'no failed check in the Application log' }
Write-Host $warning
if( $warning -match 'private key|not found in' ) { Fail 'the service account couldn''t use the certificate' }
if( -not ( Get-ChildItem $logs -Filter 'DynamicFirewallUpdater-*.log' -ErrorAction SilentlyContinue ) ) { Fail "no file log in $logs" }
if( ( Get-Service $name ).Status -ne 'Running' ) { Fail 'stopped after a failed check' }

Step 'status'
$status = & $exe status --name $name | Out-String
Write-Host $status
if( $status -notmatch 'running' ) { Fail "status doesn't say running" }

Step 'install again (idempotent)'
'' | & $exe install --name $name --config $config | Out-Null
if( $LASTEXITCODE -ne 0 ) { Fail "second install exited $LASTEXITCODE" }
if( @( Get-Service $name ).Count -ne 1 ) { Fail 'more than one service' }

Step 'kill the process: restarts after about 15 s'
$before = ServicePid
Stop-Process -Id $before -Force
Start-Sleep -Seconds 25
$service = Get-Service $name
if( $service.Status -ne 'Running' ) { Fail "not running again after a crash: $($service.Status)" }
$after = ServicePid
if( $after -eq $before -or $after -eq 0 ) { Fail "same or no process after a crash ($before, $after)" }
Write-Host "restarted: $before -> $after"

# An invalid Serilog section fails before the configuration is read: it must still reach the Event Log
# (HybridConnectionClientProxy#34). This is the numbered override, from before #19, that found it there.
Step 'A failure before the configuration is read reaches the Event Log'
$good = Get-Content -Raw $settings
$brokenLogging = '{ "Serilog": { "WriteTo": [ {}, {}, { "Args": { "path": "C:\\dfu-smoke\\x-.log" } } ] }, ' + $good.TrimStart().Substring( 1 )
Set-Content -Encoding utf8 $settings $brokenLogging
Stop-Service $name
# Event Log times are whole seconds: start the window a second early, or an entry in this same second is missed
$since = ( Get-Date ).AddSeconds( -1 )
try { Start-Service $name -ErrorAction Stop; Fail 'started with an invalid Serilog section' } catch { Write-Host "start failed, as it should: $($_.Exception.Message)" }
Start-Sleep -Seconds 2
$early = @( Get-EventLog -LogName Application -Source $source -After $since -ErrorAction SilentlyContinue | Where-Object Message -match 'Serilog' )
$early | Format-List TimeGenerated, EntryType, Message
if( $early.Count -eq 0 ) { Fail 'no Event Log entry for a failure before the configuration was read' }
if( -not ( $early | Where-Object Message -match 'Serilog:WriteTo:File' ) ) { Fail 'the Event Log entry doesn''t say to use the named form' }

Step 'install refuses an invalid Serilog section'
'' | & $exe install --name $name --config $config | Out-Null
if( $LASTEXITCODE -ne 2 ) { Fail "install with an invalid Serilog section exited $LASTEXITCODE, not 2" }

Step 'install refuses a configuration that can''t start'
Set-Content -Encoding utf8 $settings '{}'
'' | & $exe install --name $name --config $config | Out-Null
if( $LASTEXITCODE -ne 2 ) { Fail "install with a broken configuration exited $LASTEXITCODE, not 2" }

Step 'uninstall'
& $exe uninstall --name $name
if( $LASTEXITCODE -ne 0 ) { Fail "uninstall exited $LASTEXITCODE" }
if( Get-Service $name -ErrorAction SilentlyContinue ) { Fail 'service still there' }
if( ( & $exe status --name $name | Out-String ) -notmatch 'not installed' ) { Fail "status doesn't say not installed" }
& $exe uninstall --name $name
if( $LASTEXITCODE -ne 0 ) { Fail "second uninstall exited $LASTEXITCODE" }

Unregister-ScheduledTask -TaskPath '\ACS Solutions\' -TaskName 'Update Azure SQL Server Firewalls' -Confirm:$false
Remove-Item $cert.PSPath
Remove-Item $work -Recurse -Force
Write-Host ''
Write-Host 'Service smoke test passed.'
