namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// Keeps secrets out of the log: the configuration dump at Debug never shows a secret's value.
/// </summary>
internal static class SecretRedactor
{
	public const string Redacted = "(redacted)";

	private static readonly string[] SecretKeys = [ "Secret", "CertificatePassword", "Password" ];

	/// <summary>
	/// The value to log for a configuration key: redacted if the key's last segment names a secret.
	/// </summary>
	public static string? RedactSetting( string key, string? value )
	{
		var name = key[( key.LastIndexOf( ':' ) + 1 )..];
		return value is not null && SecretKeys.Contains( name, StringComparer.OrdinalIgnoreCase ) ? Redacted : value;
	}
}
