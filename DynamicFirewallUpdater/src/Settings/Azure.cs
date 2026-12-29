using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

public class Azure
{
	public const string Section = "Azure";

	[Required, MinLength( 1 )]
	public List<Directory> Directories { get; set; } = [];
}
