using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

public class Subscription
{
	public Guid Id { get; set; }

	[Required]
	public List<ResourceGroup> ResourceGroups { get; set; } = [];
}
