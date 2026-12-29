using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class FirewallUpdaterTests
{
	private static readonly Guid DirectoryA = Guid.NewGuid();
	private static readonly Guid DirectoryB = Guid.NewGuid();
	private static readonly IpRange Address = new( "203.0.113.7", "203.0.113.7" );
	private static string Rule
		=> FirewallUpdater.RuleName;

	private static ( FirewallUpdater Updater, Dictionary<Guid, FakeRules> Rules ) Create(
		Settings.Settings settings,
		IPublicAddressSource? addresses = null,
		Func<Settings.Directory, IFirewallRules>? factory = null )
	{
		var rules = new Dictionary<Guid, FakeRules>();
		var updater = new FirewallUpdater(
			settings,
			addresses ?? new FakeAddresses( Address ),
			factory ?? ( directory => rules.TryGetValue( directory.Id, out var r ) ? r : rules[directory.Id] = new FakeRules() )
		);
		return ( updater, rules );
	}

	[Fact]
	public async Task Creates_a_missing_rule_updates_a_changed_one_and_leaves_a_current_one()
	{
		var ( updater, rules ) = Create( TestSettings.With( ( DirectoryA, [ "new", "changed", "current" ] ) ) );
		var fake = rules[DirectoryA] = new FakeRules();
		fake.Rules[$"changed/{Rule}"] = new IpRange( "198.51.100.1", "198.51.100.1" );
		fake.Rules[$"current/{Rule}"] = Address;

		var result = await updater.CheckAsync( TestContext.Current.CancellationToken );

		Assert.True( result.Success );
		Assert.Equal( ( 1, 1, 1 ), ( result.Created, result.Updated, result.Unchanged ) );
		Assert.All( [ "new", "changed", "current" ], server => Assert.Equal( Address, fake.Rules[$"{server}/{Rule}"] ) );
		Assert.DoesNotContain( "set current", fake.Calls );
	}

	[Fact]
	public async Task One_failing_server_doesnt_stop_the_others()
	{
		var ( updater, rules ) = Create( TestSettings.With( ( DirectoryA, [ "first", "broken", "last" ] ) ) );
		var fake = rules[DirectoryA] = new FakeRules();
		fake.Failing["broken"] = FakeRules.Forbidden();

		var result = await updater.CheckAsync( TestContext.Current.CancellationToken );

		var failure = Assert.Single( result.Failures );
		Assert.Equal( "Server rg/broken", failure.Scope );
		Assert.Equal( "403 AuthorizationFailed: The client does not have authorization", failure.Error );
		Assert.Equal( 2, result.Created );
		Assert.Contains( "Server rg/last", result.Succeeded );
		// The 403 shows signing in worked
		Assert.Contains( CheckResult.DirectoryScope( DirectoryA ), result.Succeeded );
	}

	[Fact]
	public async Task A_sign_in_failure_is_one_directory_failure_and_other_directories_carry_on()
	{
		var ( updater, rules ) = Create( TestSettings.With( ( DirectoryA, [ "a1", "a2" ] ), ( DirectoryB, [ "b1" ] ) ) );
		var a = rules[DirectoryA] = new FakeRules();
		a.Failing["a1"] = FakeRules.SignInFailed();
		a.Failing["a2"] = FakeRules.SignInFailed();

		var result = await updater.CheckAsync( TestContext.Current.CancellationToken );

		var failure = Assert.Single( result.Failures );
		Assert.Equal( CheckResult.DirectoryScope( DirectoryA ), failure.Scope );
		Assert.StartsWith( "ClientCertificateCredential authentication failed", failure.Error );
		Assert.DoesNotContain( "get a2", a.Calls );
		Assert.Equal( 1, result.Created );
	}

	[Fact]
	public async Task A_credential_that_cant_be_made_fails_its_directory_and_is_tried_again_next_time()
	{
		var attempts = 0;
		var ( updater, _ ) = Create(
			TestSettings.With( ( DirectoryA, [ "a1" ] ) ),
			factory: _ => ++attempts == 1 ? throw new Azure.Identity.CredentialUnavailableException( "Certificate ABC not found" ) : new FakeRules()
		);

		var first = await updater.CheckAsync( TestContext.Current.CancellationToken );
		var second = await updater.CheckAsync( TestContext.Current.CancellationToken );

		Assert.Equal( "Certificate ABC not found", Assert.Single( first.Failures ).Error );
		Assert.True( second.Success );
		Assert.Equal( 2, attempts );
	}

	[Fact]
	public async Task No_public_address_is_one_failure_and_nothing_else_is_tried()
	{
		var ( updater, rules ) = Create(
			TestSettings.With( ( DirectoryA, [ "a1" ] ) ),
			new FakeAddresses( error: new HttpRequestException( "No such host is known. (api.ipify.org:443)" ) )
		);

		var result = await updater.CheckAsync( TestContext.Current.CancellationToken );

		var failure = Assert.Single( result.Failures );
		Assert.Equal( CheckResult.AddressScope, failure.Scope );
		Assert.Empty( rules );
	}

	[Fact]
	public async Task A_directory_with_an_empty_id_is_skipped()
	{
		var ( updater, rules ) = Create( TestSettings.With( ( Guid.Empty, [ "placeholder" ] ) ) );

		var result = await updater.CheckAsync( TestContext.Current.CancellationToken );

		Assert.True( result.Success );
		Assert.Empty( rules );
	}
}
