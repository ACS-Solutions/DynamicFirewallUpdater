using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

public class CGNAT
{
	public const string Section = "CGNAT";

	[Range( 16, 32 )]
	public byte SubnetLength { get; set; } = 24;

	[Range( 1, 16 )]
	public byte TTL { get; set; } = 2;
}
