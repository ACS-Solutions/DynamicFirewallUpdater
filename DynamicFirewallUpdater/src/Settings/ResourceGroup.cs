using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

public class ResourceGroup
{
	[Required]
	public string Name { get; set; } = null!;

	[Required]
	public List<string> SqlServers { get; set; } = [];
}
