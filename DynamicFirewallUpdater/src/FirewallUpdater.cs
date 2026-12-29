using Azure;
using Azure.Identity;

using Flurl.Http;

using Serilog;

namespace ACSSolutions.DynamicFirewallUpdater;

internal interface IFirewallCheck
{
	/// <summary>
	/// Makes every configured SQL server's rule allow this machine's current address.
	/// Never throws for a failure in one part: it's reported in the result, and the other parts carry on.
	/// </summary>
	Task<CheckResult> CheckAsync( CancellationToken cancellationToken );
}

/// <summary>
/// One check of every configured SQL server: keeps a firewall rule named for this machine set to its public address.
/// </summary>
internal sealed class FirewallUpdater(
	Settings.Settings settings,
	IPublicAddressSource addresses,
	Func<Settings.Directory, IFirewallRules> rulesFactory
) : IFirewallCheck
{
	private readonly Dictionary<Guid, IFirewallRules> _rules = [];

	public static string RuleName
		=> $"{Environment.MachineName} dynamic update";

	public async Task<CheckResult> CheckAsync( CancellationToken cancellationToken )
	{
		var result = new CheckResult();

		IpRange range;
		try
		{
			range = await addresses.GetAsync( cancellationToken );
		}
		catch( Exception ex ) when( !cancellationToken.IsCancellationRequested )
		{
			result.Fail( CheckResult.AddressScope, Describe( ex ) );
			return result;
		}
		result.Succeed( CheckResult.AddressScope );

		foreach( var directory in settings.Azure.Directories.Where( d => d.Id != Guid.Empty ) )
		{
			await CheckDirectoryAsync( directory, range, result, cancellationToken );
		}

		Log.Debug(
			"Check done: {Created} created, {Updated} updated, {Unchanged} unchanged, {Failed} failed",
			result.Created, result.Updated, result.Unchanged, result.Failures.Count
		);
		return result;
	}

	private async Task CheckDirectoryAsync( Settings.Directory directory, IpRange range, CheckResult result, CancellationToken cancellationToken )
	{
		var directoryScope = CheckResult.DirectoryScope( directory.Id );

		IFirewallRules rules;
		try
		{
			rules = RulesFor( directory );
		}
		catch( Exception ex ) when( !cancellationToken.IsCancellationRequested )
		{
			result.Fail( directoryScope, Describe( ex ) );
			return;
		}

		var signedIn = false;
		foreach( var server in Servers( directory ) )
		{
			var serverScope = CheckResult.ServerScope( server );
			try
			{
				await CheckServerAsync( rules, server, range, result, cancellationToken );
				result.Succeed( serverScope );
				signedIn = true;
			}
			catch( Exception ex ) when( ex is AuthenticationFailedException or CredentialUnavailableException && !cancellationToken.IsCancellationRequested )
			{
				// Signing in failed: every other server in this directory would fail the same way
				result.Fail( directoryScope, Describe( ex ) );
				return;
			}
			catch( Exception ex ) when( !cancellationToken.IsCancellationRequested )
			{
				// Signed in, but this server failed (no permission, deleted, a transient error): carry on with the others
				result.Fail( serverScope, Describe( ex ) );
				signedIn |= ex is RequestFailedException;
			}
		}

		if( signedIn )
			result.Succeed( directoryScope );
	}

	private static async Task CheckServerAsync( IFirewallRules rules, SqlServerRef server, IpRange range, CheckResult result, CancellationToken cancellationToken )
	{
		var existing = await rules.GetAsync( server, RuleName, cancellationToken );
		if( existing == range )
		{
			Log.Debug( "Server {Server}: rule {Rule} already allows {Range}", server, RuleName, range );
			result.Unchanged++;
			return;
		}

		await rules.SetAsync( server, RuleName, range, cancellationToken );
		if( existing is null )
		{
			Log.Information( "Server {Server}: created rule {Rule} for {Range}", server, RuleName, range );
			result.Created++;
		}
		else
		{
			Log.Information( "Server {Server}: changed rule {Rule} from {OldRange} to {Range}", server, RuleName, existing, range );
			result.Updated++;
		}
	}

	private IFirewallRules RulesFor( Settings.Directory directory )
	{
		if( !_rules.TryGetValue( directory.Id, out var rules ) )
		{
			// Only kept once created: a missing certificate is looked for again next time
			rules = rulesFactory( directory );
			_rules[directory.Id] = rules;
		}
		return rules;
	}

	private static IEnumerable<SqlServerRef> Servers( Settings.Directory directory )
		=> from subscription in directory.Subscriptions
		   from resourceGroup in subscription.ResourceGroups
		   from server in resourceGroup.SqlServers
		   select new SqlServerRef( subscription.Id, resourceGroup.Name, server );

	/// <summary>
	/// A failure in one line. Azure's own messages run to many lines of request detail; the first line says what
	/// went wrong.
	/// </summary>
	internal static string Describe( Exception ex )
	{
		var message = ex switch
		{
			RequestFailedException request => $"{request.Status} {request.ErrorCode}: {request.Message}",
			FlurlHttpException http => http.Message,
			_ => ex.GetBaseException().Message,
		};
		var firstLine = message.Split( '\n', 2 )[0].Trim();
		return string.IsNullOrEmpty( firstLine ) ? ex.GetType().Name : firstLine;
	}
}
