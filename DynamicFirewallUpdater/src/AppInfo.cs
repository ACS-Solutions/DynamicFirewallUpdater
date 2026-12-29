using System.Reflection;

namespace ACSSolutions.DynamicFirewallUpdater;

internal static class AppInfo
{
	public const string Name = "DynamicFirewallUpdater";

	/// <summary>
	/// The release version, or 0.0.0-dev for local builds.
	/// </summary>
	public static string Version { get; } =
		typeof( AppInfo ).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
		?? typeof( AppInfo ).Assembly.GetName().Version?.ToString()
		?? "unknown";
}
