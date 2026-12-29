using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

public class Settings
{
	public CGNAT CGNAT { get; set; } = new();

	public Schedule Schedule { get; set; } = new();

	[Required]
	public Azure Azure { get; set; } = null!;
}
