using System.ComponentModel.DataAnnotations;

using Microsoft.Extensions.Configuration;

using RecursiveDataAnnotationsValidation;

namespace ACSSolutions.DynamicFirewallUpdater;

internal static class AppConfiguration
{
	/// <summary>
	/// Configuration sections that may be logged (after redaction). Everything else, notably the
	/// process environment, is never logged.
	/// </summary>
	private static readonly string[] LoggableSections =
		[ Settings.Azure.Section, Settings.CGNAT.Section, Settings.Schedule.Section, "Serilog" ];

	/// <summary>
	/// Builds the configuration. Later sources override earlier ones:
	/// defaults (appsettings.json beside the binary, then platform defaults) → machine settings file →
	/// user secrets (Debug builds) → environment variables → command line.
	/// </summary>
	/// <param name="fileSourcesOnly">
	/// Only the settings files: no user secrets, environment variables or command line.
	/// </param>
	public static ConfigurationManager Build( string[] args, OverlayLocation overlay, bool fileSourcesOnly = false )
	{
		if( overlay.IsExplicit && !System.IO.Directory.Exists( overlay.Directory ) )
			throw new ConfigurationException(
				$"Configuration directory '{overlay.Directory}' (from {DescribeSource( overlay.Source )}) does not exist."
			);

		var configuration = new ConfigurationManager();

		// Relative paths resolve against AppContext.BaseDirectory, not the working directory
		configuration.SetBasePath( AppContext.BaseDirectory );
		configuration.AddJsonFile( ConfigurationLocator.DefaultsFile, optional: true );
		if( OperatingSystem.IsWindows() )
			configuration.AddJsonFile( ConfigurationLocator.WindowsDefaultsFile, optional: true );
		if( Logging.IsJournald )
			configuration.AddInMemoryCollection( Logging.JournaldDefaults );
		if( Hosting.ServiceHosting.IsWindowsService )
			configuration.AddInMemoryCollection( Logging.WindowsServiceDefaults );

		configuration.AddJsonFile( overlay.File, optional: true );
		if( fileSourcesOnly )
			return configuration;
#if DEBUG
		configuration.AddUserSecrets( typeof( AppConfiguration ).Assembly, optional: true );
#endif
		configuration.AddEnvironmentVariables();

		try
		{
			configuration.AddCommandLine( args );
		}
		catch( FormatException ex )
		{
			throw new ConfigurationException( $"Invalid command line: {ex.Message}" );
		}

		return configuration;
	}

	/// <summary>
	/// Binds and validates the settings.
	/// </summary>
	/// <exception cref="ConfigurationException">A setting is misspelt, has the wrong type, or is invalid.</exception>
	public static Settings.Settings BindSettings( IConfiguration configuration )
	{
		var settings = new Settings.Settings
		{
			CGNAT = BindObject<Settings.CGNAT>( configuration.GetSection( Settings.CGNAT.Section ) ),
			Schedule = BindObject<Settings.Schedule>( configuration.GetSection( Settings.Schedule.Section ) ),
		};

		var azure = configuration.GetSection( Settings.Azure.Section );
		if( azure.Exists() )
		{
			// Lists first, so that an error in an element is reported there and not as a failure of the whole section
			var directories = BindList( azure.GetSection( nameof( Settings.Azure.Directories ) ), BindDirectory );
			settings.Azure = BindObject<Settings.Azure>( azure );
			settings.Azure.Directories = directories;
		}

		var results = new List<ValidationResult>();
		if( !new RecursiveDataAnnotationValidator().TryValidateObjectRecursive( settings, new ValidationContext( settings ), results ) )
			throw new ConfigurationException(
				"Invalid settings:" + string.Concat( results.Select( result => Environment.NewLine + "  " + Describe( result ) ) )
			);

		return settings;
	}

	private static string Describe( ValidationResult result )
		=> result.MemberNames.Any()
			? $"{string.Join( ", ", result.MemberNames )}: {result.ErrorMessage}"
			: result.ErrorMessage ?? "invalid";

	private static Settings.Directory BindDirectory( IConfigurationSection section )
	{
		var subscriptions = BindList( section.GetSection( nameof( Settings.Directory.Subscriptions ) ), BindSubscription );
		var directory = BindObject<Settings.Directory>( section );
		directory.Subscriptions = subscriptions;
		return directory;
	}

	private static Settings.Subscription BindSubscription( IConfigurationSection section )
	{
		var resourceGroups = BindList( section.GetSection( nameof( Settings.Subscription.ResourceGroups ) ), BindObject<Settings.ResourceGroup> );
		var subscription = BindObject<Settings.Subscription>( section );
		subscription.ResourceGroups = resourceGroups;
		return subscription;
	}

	/// <summary>
	/// Binds a list one element at a time, before the object holding it. The binder silently skips list elements that fail to bind (a mistyped GUID,
	/// a misspelt key), which would quietly drop a directory or server; binding each one on its own reports them.
	/// </summary>
	private static List<T> BindList<T>( IConfigurationSection section, Func<IConfigurationSection, T> bind )
		=> section.GetChildren().Select( bind ).ToList();

	private static T BindObject<T>( IConfigurationSection section ) where T : new()
	{
		try
		{
			return section.Get<T>( options => options.ErrorOnUnknownConfiguration = true ) ?? new T();
		}
		catch( InvalidOperationException ex )
		{
			// The binder's messages name the key and the type, not the value, so they hold no secrets
			throw new ConfigurationException( $"{section.Path}: {ex.Message}" );
		}
	}

	/// <summary>
	/// The application's own settings with secrets redacted, in key order.
	/// </summary>
	public static IEnumerable<KeyValuePair<string, string?>> LoggableSettings( IConfiguration configuration )
		=> LoggableSections
			.SelectMany( section => configuration.GetSection( section ).AsEnumerable() )
			.Where( pair => pair.Value is not null )
			.OrderBy( pair => pair.Key, StringComparer.OrdinalIgnoreCase )
			.Select( pair => KeyValuePair.Create( pair.Key, SecretRedactor.RedactSetting( pair.Key, pair.Value ) ) );

	public static string DescribeSource( OverlaySource source )
		=> source switch
		{
			OverlaySource.CommandLine         => ConfigurationLocator.ConfigDirectorySwitch,
			OverlaySource.EnvironmentVariable => ConfigurationLocator.ConfigDirectoryVariable,
			OverlaySource.BinaryLocation      => "binary location",
			OverlaySource.WorkingDirectory    => "working directory",
			_                                 => source.ToString(),
		};
}
