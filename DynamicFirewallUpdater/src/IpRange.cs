namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// The range of addresses a firewall rule allows: one address, or a CGNAT block.
/// </summary>
internal sealed record IpRange( string Start, string End )
{
	public override string ToString()
		=> Start == End ? Start : $"{Start}-{End}";
}
