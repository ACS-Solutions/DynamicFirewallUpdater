using Azure;
using Azure.ResourceManager;
using Azure.ResourceManager.Sql;

namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// A SQL server, as named in the configuration.
/// </summary>
internal sealed record SqlServerRef( Guid Subscription, string ResourceGroup, string Server )
{
	public override string ToString()
		=> $"{ResourceGroup}/{Server}";
}

/// <summary>
/// The firewall rules of the SQL servers in one directory (tenant).
/// </summary>
internal interface IFirewallRules
{
	/// <summary>
	/// The rule's range, or null if there's no such rule.
	/// </summary>
	Task<IpRange?> GetAsync( SqlServerRef server, string ruleName, CancellationToken cancellationToken );

	/// <summary>
	/// Creates the rule, or updates its range.
	/// </summary>
	Task SetAsync( SqlServerRef server, string ruleName, IpRange range, CancellationToken cancellationToken );
}

/// <summary>
/// Firewall rules through Azure Resource Manager. One per directory, kept between checks so that its credential's
/// token is reused rather than requested every time.
/// </summary>
internal sealed class ArmFirewallRules( ArmClient client ) : IFirewallRules
{
	public async Task<IpRange?> GetAsync( SqlServerRef server, string ruleName, CancellationToken cancellationToken )
	{
		var existing = await Rules( server ).GetIfExistsAsync( ruleName, cancellationToken );
		return existing.HasValue && existing.Value is { } rule
			? new IpRange( rule.Data.StartIPAddress, rule.Data.EndIPAddress )
			: null;
	}

	public async Task SetAsync( SqlServerRef server, string ruleName, IpRange range, CancellationToken cancellationToken )
		=> await Rules( server ).CreateOrUpdateAsync(
			WaitUntil.Completed,
			ruleName,
			new SqlFirewallRuleData { StartIPAddress = range.Start, EndIPAddress = range.End },
			cancellationToken
		);

	private SqlFirewallRuleCollection Rules( SqlServerRef server )
		=> client
			.GetSqlServerResource( SqlServerResource.CreateResourceIdentifier( server.Subscription.ToString(), server.ResourceGroup, server.Server ) )
			.GetSqlFirewallRules();
}
