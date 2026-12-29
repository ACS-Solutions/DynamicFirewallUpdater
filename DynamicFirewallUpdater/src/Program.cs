using System.Runtime.InteropServices;

using ACSSolutions.DynamicFirewallUpdater;
using ACSSolutions.DynamicFirewallUpdater.Hosting;
using ACSSolutions.DynamicFirewallUpdater.Service;

using Azure.ResourceManager;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

using Serilog;

const string ScheduleSwitch = "--schedule";

// install, uninstall, status: register or inspect the Windows service or systemd user unit (#19)
if( ServiceCommand.IsServiceVerb( args ) )
	return ServiceCli.Run( args );

if( args.Contains( "--version" ) )
{
	Console.WriteLine( AppInfo.Version );
	return ExitCodes.Success;
}

if( args.Any( arg => arg is "--help" or "-h" or "-?" or "/?" ) )
{
	Console.WriteLine( Usage() );
	return ExitCodes.Success;
}

// Bootstrap logger: replaced once the configuration is read
Log.Logger = Logging.CreateBootstrapLogger();

AppDomain.CurrentDomain.UnhandledException += ( _, e ) =>
{
	// The runtime ends the process after this handler returns, so flush now
	Log.Fatal( "Unhandled exception: {Error}", e.ExceptionObject.ToString() ?? "unknown" );
	Log.CloseAndFlush();
};
TaskScheduler.UnobservedTaskException += ( _, e ) =>
	Log.Warning( "Unobserved task exception: {Error}", e.Exception.GetBaseException().Message );

try
{
	var scheduled = args.Contains( ScheduleSwitch ) || ServiceHosting.IsService;
	return await RunAsync( args.Where( arg => arg != ScheduleSwitch ).ToArray(), scheduled );
}
catch( ConfigurationException ex )
{
	Log.Fatal( "Configuration error: {Error}", ex.Message );
	return ExitCodes.ConfigurationError;
}
catch( Exception ex )
{
	Log.Fatal( "Unexpected error: {Error}", ex.ToString() );
	return ExitCodes.CheckFailed;
}
finally
{
	await Log.CloseAndFlushAsync();
}

static async Task<int> RunAsync( string[] args, bool scheduled )
{
	var overlay = ConfigurationLocator.Resolve( args );
	var configuration = AppConfiguration.Build( args, overlay );

	Log.Logger = Logging.CreateLogger( configuration );

	Log.Information(
		"{Application} {Version} starting (pid {ProcessId}, {Runtime}, {OS})",
		AppInfo.Name, AppInfo.Version, Environment.ProcessId, RuntimeInformation.FrameworkDescription, RuntimeInformation.RuntimeIdentifier
	);
	Log.Debug( "Working directory {WorkingDirectory}, binary directory {BaseDirectory}", Environment.CurrentDirectory, AppContext.BaseDirectory );
	Log.Debug(
		"{AppSettingsOverlayFile} (from {AppSettingsOverlaySource}): {AppSettingsOverlayFileExists}",
		overlay.File, AppConfiguration.DescribeSource( overlay.Source ), File.Exists( overlay.File )
	);
	foreach( var entry in AppConfiguration.LoggableSettings( configuration ) )
	{
		Log.Debug( "{Config} = {Value}", entry.Key, entry.Value );
	}

	var settings = AppConfiguration.BindSettings( configuration );
	var updater = new FirewallUpdater(
		settings,
		new PublicAddressSource( settings.CGNAT ),
		directory => new ArmFirewallRules( new ArmClient( Credentials.Create( directory, overlay.Directory ) ) )
	);

	var expiry = new CertificateExpiry( settings, overlay.Directory, TimeProvider.System );
	return scheduled
		? await RunScheduledAsync( updater, settings.Schedule, expiry.Check )
		: await RunOnceAsync( updater, settings.Schedule );
}

// With no options: one check, then exit, as before #19
static async Task<int> RunOnceAsync( FirewallUpdater updater, ACSSolutions.DynamicFirewallUpdater.Settings.Schedule schedule )
{
	using var cancellation = new CancellationTokenSource( schedule.Timeout );
	Console.CancelKeyPress += ( _, e ) =>
	{
		e.Cancel = true;
		cancellation.Cancel();
	};

	CheckResult result;
	try
	{
		result = await updater.CheckAsync( cancellation.Token );
	}
	catch( OperationCanceledException )
	{
		Log.Warning( "Cancelled" );
		return ExitCodes.CheckFailed;
	}

	new FailureLog().Record( result );
	Log.Information( "Finished: {Created} created, {Updated} updated, {Unchanged} unchanged, {Failed} failed", result.Created, result.Updated, result.Unchanged, result.Failures.Count );
	return result.Success ? ExitCodes.Success : ExitCodes.CheckFailed;
}

// As a service, or with --schedule: check on the schedule until stopped
static async Task<int> RunScheduledAsync( FirewallUpdater updater, ACSSolutions.DynamicFirewallUpdater.Settings.Schedule schedule, Action daily )
{
	using var app = ServiceHosting.Build( updater, schedule, daily );
	var scheduler = app.Services.GetRequiredService<UpdateScheduler>();

	await app.StartAsync();
	Log.Information( "Running {Mode}", ServiceHosting.IsWindowsService ? "as a Windows service" : ServiceHosting.IsSystemdService ? "under systemd" : "in the console" );

	if( ServiceHosting.IsInteractiveConsole )
	{
		var lifetime = app.Services.GetRequiredService<IHostApplicationLifetime>();
		Console.WriteLine( "Press a key or Ctrl+C to stop" );
		_ = Task.Run( () =>
		{
			try
			{
				Console.ReadKey( true );
				lifetime.StopApplication();
			}
			catch( InvalidOperationException )
			{
				// No usable console; signals still work
			}
		} );
	}

	// Stops on SIGTERM or SIGINT (Ctrl+C), a key press, or the Windows service-control manager
	await app.WaitForShutdownAsync();

	if( scheduler.ExecuteTask is { IsFaulted: true } faulted )
	{
		// The scheduler catches every failure of a check, so this is a fault in the scheduler itself
		Log.Fatal( "The scheduler stopped: {Error}", faulted.Exception?.GetBaseException().ToString() );
		await ServiceHosting.StopWithExitCodeAsync( app, ExitCodes.CheckFailed );
		return ExitCodes.CheckFailed;
	}

	Log.Information( "Stopped" );
	return ExitCodes.Success;
}

static string Usage()
	=> $"""
		{AppInfo.Name} {AppInfo.Version}
		Keeps a firewall rule named for this machine, on each configured Azure SQL server, set to its public IP address.

		Usage: {AppInfo.Name} [--schedule] [--config <dir>] [--<Section>:<Key>=<Value> ...]
		       {AppInfo.Name} install [--name <name>] [--config <dir>]{( OperatingSystem.IsWindows() ? " [--account <account>]" : "" )}
		       {AppInfo.Name} uninstall [--name <name>]
		       {AppInfo.Name} status [--name <name>]

		  --schedule      Keep checking on the schedule until a key press or Ctrl+C, as the service does.
		  --config <dir>  Directory holding appsettings.<MachineName>.json. Defaults to
		                  ${ConfigurationLocator.ConfigDirectoryVariable}, then the config directory beside the binary's bin directory.
		  --version       Print the version and exit.
		  --help          Print this help and exit.

		With no options it checks once and exits. Started by the Windows service-control manager or by systemd,
		it runs as a service instead, checking on the schedule (Schedule:IntervalSeconds, default 120) and soon
		after the network changes.

		Running as a service:
		  install         Register and start it as a {( OperatingSystem.IsWindows() ? "Windows service (asks for elevation)" : "systemd user unit, run as you" )},
		                  using the configuration directory given (or found) now. Run again to update or upgrade.
		  uninstall       Stop and remove it.
		  status          Show whether it's installed and running.
		  --name <name>   Service or unit name (default {ServiceCommand.DefaultName}).
		{( OperatingSystem.IsWindows() ? """
		  --account <a>   Windows account to run as: default its own virtual account (NT SERVICE\<name>);
		                  or LocalService, NetworkService, DOMAIN\gmsa$, or a user (password prompted for).

		""" : "" )}
		Settings are read from appsettings.json, the machine settings file, environment variables and the command
		line, later sources winning.

		Exit codes: {ExitCodes.Success} success (or stopped), {ExitCodes.CheckFailed} a check failed for a server or directory (or an unexpected error),
		{ExitCodes.ConfigurationError} configuration error, {ExitCodes.ElevationRequired} needs an administrator (install, uninstall).
		""";
