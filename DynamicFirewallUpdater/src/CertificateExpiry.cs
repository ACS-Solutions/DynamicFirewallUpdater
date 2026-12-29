using Azure.Identity;

using Serilog;

namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// Warns, at start and daily, when a certificate the updater signs in with is about to expire (#20): once it has, every
/// server in its directory stops being updated.
/// </summary>
internal sealed class CertificateExpiry( Settings.Settings settings, string configDirectory, TimeProvider time )
{
	public static readonly TimeSpan WarnWithin = TimeSpan.FromDays( 30 );

	public void Check()
	{
		foreach( var directory in settings.Azure.Directories.Where( d => d.Id != Guid.Empty ) )
		{
			DateTimeOffset expires;
			try
			{
				using var certificate = Credentials.LoadCertificate( directory, configDirectory );
				if( certificate is null )
					continue;
				expires = certificate.NotAfter;
			}
			catch( CredentialUnavailableException )
			{
				// The check itself reports a certificate it can't use
				continue;
			}

			var left = expires - time.GetUtcNow();
			if( left > WarnWithin )
				continue;

			Log.Warning(
				"Directory {Directory}: its certificate {Expiry}. Renew it with Setup-DynamicFirewallUpdater.ps1 -RenewCertificate, " +
				"or replace it by hand if that script didn't make it",
				directory.Id.ToString(),
				left <= TimeSpan.Zero ? $"expired on {expires:yyyy-MM-dd}" : $"expires on {expires:yyyy-MM-dd}, in {Math.Ceiling( left.TotalDays )} days"
			);
		}
	}
}
