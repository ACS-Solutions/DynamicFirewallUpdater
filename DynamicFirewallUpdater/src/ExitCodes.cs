namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// Process exit codes. Part of the contract with service managers: a systemd unit uses
/// <c>RestartPreventExitStatus=2</c> so that a broken configuration is not restarted in a loop.
/// </summary>
internal static class ExitCodes
{
	/// <summary>A one-off check succeeded everywhere; the scheduler was stopped cleanly; or <c>--version</c> / <c>--help</c>.</summary>
	public const int Success = 0;

	/// <summary>A one-off check failed for at least one server or directory, or an unexpected error.</summary>
	public const int CheckFailed = 1;

	/// <summary>Invalid or missing configuration. Restarting will not help until the configuration changes.</summary>
	public const int ConfigurationError = 2;

	/// <summary>
	/// <c>install</c> or <c>uninstall</c> on Windows needs an administrator, and couldn't get one: run
	/// non-interactively without elevation, or the UAC prompt was declined. Never returned by the updater itself.
	/// The same code as HybridConnectionClientProxy's.
	/// </summary>
	public const int ElevationRequired = 4;
}
