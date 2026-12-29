using Microsoft.Extensions.Configuration;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class SettingsTests
{
	private const string Tenant = "11111111-1111-1111-1111-111111111111";
	private const string Client = "22222222-2222-2222-2222-222222222222";
	private const string Subscription = "33333333-3333-3333-3333-333333333333";

	private static Dictionary<string, string?> Valid()
		=> new()
		{
			["Azure:Directories:0:Id"] = Tenant,
			["Azure:Directories:0:ServicePrincipal:Id"] = Client,
			["Azure:Directories:0:ServicePrincipal:CertificateThumbprint"] = "ABCDEF",
			["Azure:Directories:0:Subscriptions:0:Id"] = Subscription,
			["Azure:Directories:0:Subscriptions:0:ResourceGroups:0:Name"] = "rg",
			["Azure:Directories:0:Subscriptions:0:ResourceGroups:0:SqlServers:0"] = "server-a",
			["Azure:Directories:0:Subscriptions:0:ResourceGroups:0:SqlServers:1"] = "server-b",
		};

	private static Settings.Settings Bind( Dictionary<string, string?> values )
		=> AppConfiguration.BindSettings( new ConfigurationBuilder().AddInMemoryCollection( values ).Build() );

	private static ConfigurationException BindFails( Dictionary<string, string?> values )
		=> Assert.Throws<ConfigurationException>( () => Bind( values ) );

	[Fact]
	public void Binds_a_valid_configuration_with_default_schedule_and_cgnat()
	{
		var settings = Bind( Valid() );

		var directory = Assert.Single( settings.Azure.Directories );
		Assert.Equal( Guid.Parse( Tenant ), directory.Id );
		Assert.Equal( [ "server-a", "server-b" ], directory.Subscriptions[0].ResourceGroups[0].SqlServers );
		Assert.Equal( TimeSpan.FromMinutes( 2 ), settings.Schedule.Interval );
		Assert.Equal( TimeSpan.FromSeconds( 60 ), settings.Schedule.Timeout );
		Assert.Equal( 24, settings.CGNAT.SubnetLength );
	}

	[Fact]
	public void Schedule_interval_is_configurable()
	{
		var values = Valid();
		values["Schedule:IntervalSeconds"] = "300";

		Assert.Equal( TimeSpan.FromMinutes( 5 ), Bind( values ).Schedule.Interval );
	}

	[Theory]
	[InlineData( "10" )]
	[InlineData( "100000" )]
	public void Schedule_interval_out_of_range_is_a_configuration_error( string seconds )
	{
		var values = Valid();
		values["Schedule:IntervalSeconds"] = seconds;

		Assert.Contains( "IntervalSeconds", BindFails( values ).Message );
	}

	[Fact]
	public void A_misspelt_key_is_a_configuration_error()
	{
		var values = Valid();
		values["Schedule:IntervalSecond"] = "300";

		Assert.Contains( "IntervalSecond", BindFails( values ).Message );
	}

	[Fact]
	public void A_bad_guid_in_a_directory_is_reported_not_skipped()
	{
		// The binder on its own would silently drop this directory
		var values = Valid();
		values["Azure:Directories:0:Id"] = "<Directory 1 Guid>";

		Assert.Contains( "Azure:Directories:0", BindFails( values ).Message );
	}

	[Fact]
	public void A_bad_guid_in_a_subscription_is_reported_not_skipped()
	{
		var values = Valid();
		values["Azure:Directories:0:Subscriptions:0:Id"] = "not-a-guid";

		Assert.Contains( "Azure:Directories:0:Subscriptions:0", BindFails( values ).Message );
	}

	[Fact]
	public void No_azure_section_is_a_configuration_error()
		=> BindFails( new Dictionary<string, string?> { ["Schedule:IntervalSeconds"] = "120" } );

	[Fact]
	public void Two_credentials_is_a_configuration_error()
	{
		var values = Valid();
		values["Azure:Directories:0:ServicePrincipal:Secret"] = "s3cret";

		var ex = BindFails( values );
		Assert.Contains( "exactly one", ex.Message );
		Assert.DoesNotContain( "s3cret", ex.Message );
	}

	[Fact]
	public void No_credential_is_a_configuration_error()
	{
		var values = Valid();
		values.Remove( "Azure:Directories:0:ServicePrincipal:CertificateThumbprint" );

		Assert.Contains( "exactly one", BindFails( values ).Message );
	}

	[Fact]
	public void A_certificate_path_is_a_credential()
	{
		var values = Valid();
		values.Remove( "Azure:Directories:0:ServicePrincipal:CertificateThumbprint" );
		values["Azure:Directories:0:ServicePrincipal:CertificatePath"] = "dfu.pem";

		Assert.Equal( "dfu.pem", Bind( values ).Azure.Directories[0].ServicePrincipal.CertificatePath );
	}

	[Fact]
	public void Loggable_settings_redact_secrets()
	{
		var values = Valid();
		values["Azure:Directories:0:ServicePrincipal:Secret"] = "s3cret";
		values["Azure:Directories:0:ServicePrincipal:CertificatePassword"] = "pa55";
		values["Unrelated:Secret"] = "other";

		var logged = AppConfiguration.LoggableSettings( new ConfigurationBuilder().AddInMemoryCollection( values ).Build() ).ToList();

		Assert.DoesNotContain( logged, pair => pair.Value is "s3cret" or "pa55" or "other" );
		Assert.Contains( logged, pair => pair.Key == "Azure:Directories:0:ServicePrincipal:Secret" && pair.Value == SecretRedactor.Redacted );
		Assert.Contains( logged, pair => pair.Value == "server-a" );
	}
}
