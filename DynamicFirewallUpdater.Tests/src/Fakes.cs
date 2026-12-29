using Azure;
using Azure.Identity;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

internal sealed class FakeAddresses( IpRange? range = null, Exception? error = null ) : IPublicAddressSource
{
	public Task<IpRange> GetAsync( CancellationToken cancellationToken )
		=> error is null ? Task.FromResult( range ?? new IpRange( "203.0.113.7", "203.0.113.7" ) ) : Task.FromException<IpRange>( error );
}

internal sealed class FakeRules : IFirewallRules
{
	public Dictionary<string, IpRange> Rules { get; } = [];

	/// <summary>
	/// Servers whose calls fail, and how.
	/// </summary>
	public Dictionary<string, Exception> Failing { get; } = [];

	public List<string> Calls { get; } = [];

	public Task<IpRange?> GetAsync( SqlServerRef server, string ruleName, CancellationToken cancellationToken )
	{
		Calls.Add( $"get {server.Server}" );
		if( Failing.TryGetValue( server.Server, out var error ) )
			return Task.FromException<IpRange?>( error );
		return Task.FromResult( Rules.TryGetValue( $"{server.Server}/{ruleName}", out var range ) ? range : null );
	}

	public Task SetAsync( SqlServerRef server, string ruleName, IpRange range, CancellationToken cancellationToken )
	{
		Calls.Add( $"set {server.Server}" );
		Rules[$"{server.Server}/{ruleName}"] = range;
		return Task.CompletedTask;
	}

	public static RequestFailedException Forbidden()
		=> new( 403, "The client does not have authorization\nlong detail", "AuthorizationFailed", null );

	public static AuthenticationFailedException SignInFailed()
		=> new( "ClientCertificateCredential authentication failed: AADSTS700027\nmore" );
}

internal static class TestSettings
{
	public static Settings.Settings With( params ( Guid Directory, string[] Servers )[] directories )
		=> new()
		{
			Azure = new Settings.Azure
			{
				Directories = directories.Select( d => new Settings.Directory
				{
					Id = d.Directory,
					ServicePrincipal = new Settings.ServicePrincipal { Id = Guid.NewGuid(), Secret = "x" },
					Subscriptions =
					[
						new Settings.Subscription
						{
							Id = Guid.NewGuid(),
							ResourceGroups = [ new Settings.ResourceGroup { Name = "rg", SqlServers = [ .. d.Servers ] } ],
						},
					],
				} ).ToList(),
			},
		};
}
