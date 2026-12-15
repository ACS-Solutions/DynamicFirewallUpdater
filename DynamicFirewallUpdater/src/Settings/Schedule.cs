using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

/// <summary>
/// When checks run while running as a service, or with <c>--schedule</c> (#19).
/// </summary>
public class Schedule
{
	public const string Section = "Schedule";

	/// <summary>
	/// Time from the start of one check to the start of the next.
	/// </summary>
	[Range( 30, 86400 )]
	public int IntervalSeconds { get; set; } = 120;

	/// <summary>
	/// A check still running after this long is abandoned.
	/// </summary>
	[Range( 5, 3600 )]
	public int TimeoutSeconds { get; set; } = 60;

	public TimeSpan Interval
		=> TimeSpan.FromSeconds( IntervalSeconds );

	public TimeSpan Timeout
		=> TimeSpan.FromSeconds( TimeoutSeconds );
}
