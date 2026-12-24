using ACSSolutions.DynamicFirewallUpdater.Service;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

/// <summary>
/// Running as a Windows service or systemd user unit (#19): the parts that don't need a service manager.
/// </summary>
public class ServiceCommandTests
{
	[Theory]
	[InlineData( "install" )]
	[InlineData( "uninstall" )]
	[InlineData( "status" )]
	public void Verbs_are_recognised( string verb )
		=> Assert.True( ServiceCommand.IsServiceVerb( [ verb, "--name", "x" ] ) );

	[Theory]
	[InlineData()]
	[InlineData( "--config", "/etc/dfu" )]
	[InlineData( "--schedule" )]
	[InlineData( "--Schedule:IntervalSeconds=60" )]
	[InlineData( "Install" )]
	public void Ordinary_command_lines_are_not_service_verbs( params string[] args )
		=> Assert.False( ServiceCommand.IsServiceVerb( args ) );

	[Fact]
	public void Install_options_are_read()
	{
		var request = ServiceCommand.Parse( [ "install", "--name", "dfu", "--config=/srv/dfu", "--account", @"CONTOSO\svc$" ], windows: true );

		Assert.Equal( new ServiceRequest( ServiceVerb.Install, "dfu", "/srv/dfu", @"CONTOSO\svc$", false ), request );
	}

	[Fact]
	public void No_name_uses_the_platform_default()
	{
		Assert.Equal( "DynamicFirewallUpdater", ServiceCommand.Parse( [ "status" ], windows: true ).Name );
		Assert.Equal( "dynamicfirewallupdater", ServiceCommand.Parse( [ "status" ], windows: false ).Name );
	}

	[Fact]
	public void The_elevated_switch_is_recognised()
		=> Assert.True( ServiceCommand.Parse( [ "uninstall", "--elevated" ], windows: true ).Elevated );

	[Fact]
	public void A_unit_name_with_its_suffix_drops_it()
		=> Assert.Equal( "dfu", ServiceCommand.Parse( [ "status", "--name", "dfu.service" ], windows: false ).Name );

	[Theory]
	[InlineData( "install", "--account", "bob" )]          // Linux: a user unit runs as its installer
	[InlineData( "status", "--config", "/x" )]             // config is for install only
	[InlineData( "install", "--bogus", "x" )]
	[InlineData( "install", "stray" )]
	[InlineData( "install", "--name" )]                    // no value
	[InlineData( "install", "--name", "bad name" )]
	[InlineData( "install", "--name", "tmpl@" )]
	public void Invalid_linux_command_lines_are_configuration_errors( params string[] args )
		=> Assert.Throws<ConfigurationException>( () => ServiceCommand.Parse( args, windows: false ) );

	[Theory]
	[InlineData( "install", "--name", @"a\b" )]
	[InlineData( "install", "--name", "a/b" )]
	public void Invalid_windows_names_are_configuration_errors( params string[] args )
		=> Assert.Throws<ConfigurationException>( () => ServiceCommand.Parse( args, windows: true ) );
}

public class SystemdUnitTests
{
	// The unit is only written on Linux, and its paths are built with Linux's separators
	private const string LinuxOnly = "systemd units are written on Linux only";

	public static bool IsLinux
		=> OperatingSystem.IsLinux();

	private static ServicePlan Plan( string fileName, string[] prefix, string program, string config )
		=> new( fileName, prefix, program, config, new Settings.Settings() );

	[Fact( Skip = LinuxOnly, SkipUnless = nameof( IsLinux ) )]
	public void The_unit_has_the_restart_policy_and_configuration_directory()
	{
		var unit = SystemdUserServiceManager.RenderUnit(
			"dynamicfirewallupdater",
			Plan( "/home/me/.local/lib/dfu/DynamicFirewallUpdater", [], "/home/me/.local/lib/dfu/DynamicFirewallUpdater", "/home/me/.config/dfu" )
		);

		Assert.Contains( "\nType=notify\n", unit );
		Assert.Contains( "\nExecStart=/home/me/.local/lib/dfu/DynamicFirewallUpdater\n", unit );
		Assert.Contains( "\nWorkingDirectory=/home/me/.local/lib/dfu\n", unit );
		Assert.Contains( "\nEnvironment=\"DFU_CONFIG_DIR=/home/me/.config/dfu\"\n", unit );
		Assert.Contains( "\nRestart=on-failure\n", unit );
		Assert.Contains( "\nRestartSec=15\n", unit );
		Assert.Contains( "\nRestartPreventExitStatus=2\n", unit );
		Assert.Contains( "\nStartLimitIntervalSec=600\n", unit );
		Assert.Contains( "\nStartLimitBurst=5\n", unit );
		Assert.Contains( "\nTimeoutStopSec=30\n", unit );
		Assert.Contains( "\nWantedBy=default.target\n", unit );
		Assert.DoesNotContain( "\r", unit );
		Assert.DoesNotContain( "--schedule", unit );
	}

	[Fact( Skip = LinuxOnly, SkipUnless = nameof( IsLinux ) )]
	public void Under_dotnet_the_unit_runs_the_assembly()
	{
		var unit = SystemdUserServiceManager.RenderUnit(
			"x",
			Plan( "/usr/bin/dotnet", [ "/opt/dfu/DynamicFirewallUpdater.dll" ], "/opt/dfu/DynamicFirewallUpdater.dll", "/opt/dfu/config" )
		);

		Assert.Contains( "\nExecStart=/usr/bin/dotnet /opt/dfu/DynamicFirewallUpdater.dll\n", unit );
		Assert.Contains( "\nWorkingDirectory=/opt/dfu\n", unit );
	}

	[Theory]
	[InlineData( "/plain/path", "/plain/path" )]
	[InlineData( "/with space/x", "\"/with space/x\"" )]
	[InlineData( "/100%/x", "/100%%/x" )]
	[InlineData( "/$HOME/x", "/$$HOME/x" )]
	[InlineData( "/a \"q\"/x", "\"/a \\\"q\\\"/x\"" )]
	[InlineData( "/back\\slash", "\"/back\\\\slash\"" )]
	public void Exec_arguments_are_escaped_for_systemd( string argument, string expected )
		=> Assert.Equal( expected, SystemdUserServiceManager.QuoteExecArgument( argument ) );

	[Fact( Skip = LinuxOnly, SkipUnless = nameof( IsLinux ) )]
	public void Specifiers_in_paths_are_escaped()
	{
		var unit = SystemdUserServiceManager.RenderUnit( "x", Plan( "/opt/50%/dfu", [], "/opt/50%/dfu", "/etc/50% off" ) );

		Assert.Contains( "\nExecStart=/opt/50%%/dfu\n", unit );
		Assert.Contains( "\nWorkingDirectory=/opt/50%%\n", unit );
		Assert.Contains( "\nEnvironment=\"DFU_CONFIG_DIR=/etc/50%% off\"\n", unit );
	}

	[Fact( Skip = LinuxOnly, SkipUnless = nameof( IsLinux ) )]
	public void The_unit_path_follows_XDG_CONFIG_HOME()
	{
		Assert.Equal( "/x/systemd/user/a.service", SystemdUserServiceManager.UnitPath( "a", xdgConfigHome: "/x", home: "/home/me" ) );
		Assert.Equal( "/home/me/.config/systemd/user/a.service", SystemdUserServiceManager.UnitPath( "a", xdgConfigHome: "", home: "/home/me" ) );
	}
}

public class ServiceAccountTests
{
	[Theory]
	[InlineData( null, "Virtual", @"NT SERVICE\Dfu" )]
	[InlineData( "", "Virtual", @"NT SERVICE\Dfu" )]
	[InlineData( @"NT SERVICE\dfu", "Virtual", @"NT SERVICE\Dfu" )]
	[InlineData( "LocalService", "LocalService", @"NT AUTHORITY\LocalService" )]
	[InlineData( "NetworkService", "NetworkService", @"NT AUTHORITY\NetworkService" )]
	[InlineData( @"CONTOSO\dfu$", "GroupManaged", @"CONTOSO\dfu$" )]
	[InlineData( "bob", "User", @".\bob" )]
	[InlineData( @"CONTOSO\bob", "User", @"CONTOSO\bob" )]
	[InlineData( "bob@contoso.com", "User", "bob@contoso.com" )]
	public void Accounts_are_parsed( string? account, string kind, string startName )
	{
		var parsed = ServiceAccount.Parse( account, "Dfu" );

		Assert.Equal( kind, parsed.Kind.ToString() );
		Assert.Equal( startName, parsed.StartName );
	}

	[Theory]
	[InlineData( "LocalSystem" )]
	[InlineData( "system" )]
	[InlineData( @"NT AUTHORITY\SYSTEM" )]
	[InlineData( @"NT SERVICE\SomethingElse" )]
	[InlineData( "dfu$" )]
	public void Refused_accounts_are_configuration_errors( string account )
		=> Assert.Throws<ConfigurationException>( () => ServiceAccount.Parse( account, "Dfu" ) );
}

public class WindowsCommandLineTests
{
	[Theory]
	[InlineData( "plain", "plain" )]
	[InlineData( "", "\"\"" )]
	[InlineData( @"C:\Program Files\x.exe", "\"C:\\Program Files\\x.exe\"" )]
	[InlineData( @"C:\dir with space\", "\"C:\\dir with space\\\\\"" )]
	[InlineData( "say \"hi\"", "\"say \\\"hi\\\"\"" )]
	public void Quoting_follows_CommandLineToArgv( string argument, string expected )
		=> Assert.Equal( expected, WindowsCommandLine.Quote( argument ) );
}

public sealed class ServicePlanTests : IDisposable
{
	private const string Valid = """
		{ "Azure": { "Directories": [ { "Id": "11111111-1111-1111-1111-111111111111",
		  "ServicePrincipal": { "Id": "22222222-2222-2222-2222-222222222222", "Secret": "s3cret" },
		  "Subscriptions": [ { "Id": "33333333-3333-3333-3333-333333333333", "ResourceGroups": [ { "Name": "rg", "SqlServers": [ "srv" ] } ] } ] } ] } }
		""";

	private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory( "dfu-plan-" );

	private OverlayLocation Overlay
		=> new( _directory.FullName, OverlaySource.CommandLine );

	private void WriteSettings( string json )
		=> File.WriteAllText( Path.Combine( _directory.FullName, ConfigurationLocator.OverlayFileName ), json );

	public void Dispose()
		=> _directory.Delete( recursive: true );

	[Fact]
	public void A_valid_configuration_passes()
	{
		WriteSettings( Valid );

		Assert.Equal( "srv", ServicePlan.CheckConfiguration( Overlay ).Azure.Directories[0].Subscriptions[0].ResourceGroups[0].SqlServers[0] );
	}

	[Fact]
	public void An_empty_configuration_is_an_error_naming_the_file()
	{
		WriteSettings( "{}" );

		var ex = Assert.Throws<ConfigurationException>( () => ServicePlan.CheckConfiguration( Overlay ) );

		Assert.Contains( ConfigurationLocator.OverlayFileName, ex.Message );
	}

	[Fact]
	public void Invalid_logging_settings_are_a_configuration_error_with_a_hint()
	{
		// An override in the numbered form used before #19, as found on a Windows machine with
		// HybridConnectionClientProxy (#34): entry 2 has no Name now that the default sinks are named
		WriteSettings( Valid.Replace( "{ \"Azure\"", "{ \"Serilog\": { \"WriteTo\": [ {}, {}, { \"Args\": { \"path\": \"C:\\\\logs\\\\dfu-.log\" } } ] }, \"Azure\"" ) );

		var ex = Assert.Throws<ConfigurationException>( () => ServicePlan.CheckConfiguration( Overlay ) );

		Assert.Contains( "Serilog", ex.Message );
		Assert.Contains( ConfigurationLocator.OverlayFileName, ex.Message );
		Assert.Contains( "Serilog:WriteTo:2", ex.Message );
		Assert.Contains( "Serilog:WriteTo:File:Args:path", ex.Message );
	}

	[Fact]
	public void Named_logging_overrides_pass()
	{
		WriteSettings( Valid.Replace( "{ \"Azure\"", "{ \"Serilog\": { \"WriteTo\": { \"File\": { \"Name\": \"File\", \"Args\": { \"path\": \"dfu-.log\" } } } }, \"Azure\"" ) );

		ServicePlan.CheckConfiguration( Overlay );
	}

	[Fact]
	public void The_installing_shells_environment_is_ignored()
	{
		// The service won't see the installing user's environment variables, so install mustn't count them
		WriteSettings( "{}" );
		Environment.SetEnvironmentVariable( "Azure__Directories__0__Id", "11111111-1111-1111-1111-111111111111" );
		try
		{
			Assert.Throws<ConfigurationException>( () => ServicePlan.CheckConfiguration( Overlay ) );
		}
		finally
		{
			Environment.SetEnvironmentVariable( "Azure__Directories__0__Id", null );
		}
	}

	[Fact]
	public void A_missing_configuration_directory_is_an_error()
	{
		var missing = Path.Combine( Path.GetTempPath(), $"dfu-missing-{Guid.NewGuid():N}" );

		var ex = Assert.Throws<ConfigurationException>( () =>
			ServicePlan.Create( new ServiceRequest( ServiceVerb.Install, "x", missing, null, false ) ) );

		Assert.Contains( "does not exist", ex.Message );
	}

	[Fact]
	public void Secret_files_are_the_settings_file_with_a_secret_and_each_certificate_file()
	{
		WriteSettings( Valid.Replace( "\"Secret\": \"s3cret\"", "\"CertificatePath\": \"dfu.pem\"" ) );
		File.WriteAllText( Path.Combine( _directory.FullName, "dfu.pem" ), "" );
		var withPath = new ServicePlan( "x", [], "x", _directory.FullName, ServicePlan.CheckConfiguration( Overlay ) );

		Assert.Equal( [ Path.Combine( _directory.FullName, "dfu.pem" ) ], SecretFiles.Find( withPath ).Select( f => f.Path ) );

		WriteSettings( Valid );
		var withSecret = new ServicePlan( "x", [], "x", _directory.FullName, ServicePlan.CheckConfiguration( Overlay ) );

		Assert.Equal( [ withSecret.SettingsFile ], SecretFiles.Find( withSecret ).Select( f => f.Path ) );
	}

	[Fact]
	public void Octal_modes_are_shown_as_chmod_would()
		=> Assert.Equal( "644", SecretFiles.Octal( UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead ) );
}
