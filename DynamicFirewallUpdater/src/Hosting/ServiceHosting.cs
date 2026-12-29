using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Systemd;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;

namespace ACSSolutions.DynamicFirewallUpdater.Hosting;

/// <summary>
/// Builds the Generic Host that runs <see cref="UpdateScheduler"/>. Which lifetime it gets is decided by how the process
/// was started, never by an option: by the Windows service-control manager, a Windows service; by systemd, a systemd
/// service (readiness and stop notification when the unit is <c>Type=notify</c>); otherwise the console, for
/// <c>--schedule</c>.
/// </summary>
internal static class ServiceHosting
{
	/// <summary>
	/// Whether the Windows service-control manager started this process.
	/// </summary>
	public static bool IsWindowsService { get; } = OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService();

	/// <summary>
	/// Whether systemd started this process as a service.
	/// </summary>
	public static bool IsSystemdService { get; } = OperatingSystem.IsLinux() && SystemdHelpers.IsSystemdService();

	public static bool IsService
		=> IsWindowsService || IsSystemdService;

	/// <summary>
	/// A person at a console, who can stop it with a key press.
	/// </summary>
	public static bool IsInteractiveConsole
		=> !IsWindowsService && !Console.IsInputRedirected && Environment.UserInteractive;

	/// <summary>
	/// How long a stop waits for a running check to end.
	/// </summary>
	public static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds( 10 );

	public static IHost Build( IFirewallCheck check, Settings.Schedule schedule, Action daily )
	{
		// No default configuration sources or logging providers: configuration is already built, and Serilog logs
		var builder = Host.CreateEmptyApplicationBuilder( new HostApplicationBuilderSettings
		{
			ApplicationName = AppInfo.Name,
			ContentRootPath = AppContext.BaseDirectory,
		} );

		builder.Services.Configure<ConsoleLifetimeOptions>( options => options.SuppressStatusMessages = true );
		builder.Services.Configure<HostOptions>( options => options.ShutdownTimeout = ShutdownTimeout );

		// Each does nothing unless the process was started by that service manager
		builder.Services.AddWindowsService( options => options.ServiceName = AppInfo.Name );
		// AddWindowsService also adds the host's own Event Log logger, which repeated our start and stop as
		// "Category: Microsoft.Hosting.Lifetime" entries (seen on squibble, 24 Dec 2026). Serilog does the logging.
		builder.Logging.ClearProviders();
		builder.Services.AddSystemd();

		builder.Services.AddSingleton( new UpdateScheduler( check, schedule, TimeProvider.System, new SystemNetworkChanges(), daily ) );
		builder.Services.AddHostedService( services => services.GetRequiredService<UpdateScheduler>() );

		return builder.Build();
	}

	/// <summary>
	/// Stops the host after a failure. As a Windows service, it first sets the exit code the service reports when it
	/// stops: a stop with a non-zero code is what the service's failure actions ("restart on stops with errors")
	/// act on. Elsewhere the process's own exit code does that job.
	/// </summary>
	public static async Task StopWithExitCodeAsync( IHost host, int exitCode )
	{
		if( OperatingSystem.IsWindows() && host.Services.GetService<IHostLifetime>() is WindowsServiceLifetime windowsService )
			windowsService.ExitCode = exitCode;

		try
		{
			using var timeout = new CancellationTokenSource( ShutdownTimeout );
			await host.StopAsync( timeout.Token );
		}
		catch( Exception ex ) when( ex is OperationCanceledException or AggregateException )
		{
			// Best effort: the caller is about to exit with exitCode anyway
		}
	}
}
