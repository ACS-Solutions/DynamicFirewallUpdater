using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

/// <summary>
/// An Entra tenant, the service principal used in it, and the SQL servers to update there.
/// </summary>
public class Directory
{
	public Guid Id { get; set; }

	[Required]
	public ServicePrincipal ServicePrincipal { get; set; } = null!;

	[Required]
	public List<Subscription> Subscriptions { get; set; } = [];
}
