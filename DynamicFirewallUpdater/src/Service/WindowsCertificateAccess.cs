using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace ACSSolutions.DynamicFirewallUpdater.Service;

/// <summary>
/// Lets the service account use the certificates the configuration names by thumbprint (#19). A service account can't
/// see the installing user's own store, and can't read a machine certificate's private key unless it's granted.
/// </summary>
[SupportedOSPlatform( "windows" )]
internal static class WindowsCertificateAccess
{
	public static void Grant( ServicePlan plan, SecurityIdentifier sid, string accountName )
	{
		var thumbprints = plan.Settings.Azure.Directories
			.Select( directory => directory.ServicePrincipal.CertificateThumbprint )
			.Where( thumbprint => !string.IsNullOrWhiteSpace( thumbprint ) )
			.Select( thumbprint => Credentials.NormaliseThumbprint( thumbprint! ) )
			.Distinct();

		foreach( var thumbprint in thumbprints )
		{
			var certificate = Find( StoreLocation.LocalMachine, thumbprint ) ?? OfferToMove( thumbprint );
			if( certificate is null )
				continue;

			using( certificate )
				GrantPrivateKey( certificate, sid, accountName );
		}
	}

	/// <summary>
	/// A certificate found only in the installing user's own store: offers to move it to the machine store, where the
	/// service can be given its key. The key is imported as non-exportable.
	/// </summary>
	private static X509Certificate2? OfferToMove( string thumbprint )
	{
		using var userCertificate = Find( StoreLocation.CurrentUser, thumbprint );
		if( userCertificate is null )
		{
			Console.WriteLine( $"Warning: certificate {thumbprint} isn't in the LocalMachine or your CurrentUser My store. Its directory won't be updated until it's in LocalMachine." );
			return null;
		}

		Console.WriteLine( $"Certificate {thumbprint} ({userCertificate.Subject}) is in your own store, which the service can't see." );
		if( !ServiceCli.Confirm( "  Move it to the machine store (LocalMachine\\My), with its key no longer exportable?" ) )
		{
			Console.WriteLine( "  Left in place: that directory won't be updated by the service. Run install again to move it later." );
			return null;
		}

		byte[] pfx;
		var password = Convert.ToBase64String( RandomNumberGenerator.GetBytes( 24 ) );
		try
		{
			pfx = userCertificate.Export( X509ContentType.Pkcs12, password );
		}
		catch( CryptographicException ex )
		{
			Console.WriteLine( $"  Can't move it: its private key can't be exported ({ex.Message}). Create a certificate in LocalMachine\\My instead (Certificate Generator.ps1 -LocalMachine)." );
			return null;
		}

		var machineCertificate = X509CertificateLoader.LoadPkcs12( pfx, password, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet );
		CryptographicOperations.ZeroMemory( pfx );

		using( var machine = new X509Store( StoreName.My, StoreLocation.LocalMachine ) )
		{
			machine.Open( OpenFlags.ReadWrite );
			machine.Add( machineCertificate );
		}

		using( var user = new X509Store( StoreName.My, StoreLocation.CurrentUser ) )
		{
			user.Open( OpenFlags.ReadWrite );
			user.Remove( userCertificate );
		}

		Console.WriteLine( "  Moved." );
		return machineCertificate;
	}

	/// <summary>
	/// Grants read access to the file holding the certificate's private key: CNG keys under Crypto\Keys, older (CAPI)
	/// ones under Crypto\RSA\MachineKeys.
	/// </summary>
	private static void GrantPrivateKey( X509Certificate2 certificate, SecurityIdentifier sid, string accountName )
	{
		if( !certificate.HasPrivateKey )
		{
			Console.WriteLine( $"Warning: certificate {certificate.Thumbprint} in LocalMachine\\My has no private key, so it can't be used to sign in." );
			return;
		}

		var keyFile = PrivateKeyFile( certificate );
		if( keyFile is null )
		{
			Console.WriteLine( $"Warning: can't find the private key file of certificate {certificate.Thumbprint}: grant {accountName} read access to its key in certlm.msc (All Tasks, Manage Private Keys)." );
			return;
		}

		var file = new FileInfo( keyFile );
		var acl = file.GetAccessControl();
		acl.AddAccessRule( new FileSystemAccessRule( sid, FileSystemRights.Read, AccessControlType.Allow ) );
		file.SetAccessControl( acl );
		Console.WriteLine( $"  {accountName} can use the private key of certificate {certificate.Thumbprint} ({certificate.Subject})." );
	}

	internal static string? PrivateKeyFile( X509Certificate2 certificate )
	{
		string? uniqueName;
		using( var rsa = certificate.GetRSAPrivateKey() )
		using( var ecdsa = rsa is null ? certificate.GetECDsaPrivateKey() : null )
		{
			AsymmetricAlgorithm? key = rsa is not null ? rsa : ecdsa;
			uniqueName = key switch
			{
				RSACng cng => cng.Key.UniqueName,
				ECDsaCng cng => cng.Key.UniqueName,
				RSACryptoServiceProvider csp => csp.CspKeyContainerInfo.UniqueKeyContainerName,
				_ => null,
			};
		}

		if( string.IsNullOrEmpty( uniqueName ) )
			return null;

		var crypto = Path.Combine( Environment.GetFolderPath( Environment.SpecialFolder.CommonApplicationData ), "Microsoft", "Crypto" );
		return new[] { Path.Combine( crypto, "Keys" ), Path.Combine( crypto, "RSA", "MachineKeys" ), Path.Combine( crypto, "SystemKeys" ) }
			.Select( directory => Path.Combine( directory, uniqueName ) )
			.FirstOrDefault( File.Exists );
	}

	private static X509Certificate2? Find( StoreLocation location, string thumbprint )
	{
		using var store = new X509Store( StoreName.My, location );
		store.Open( OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly );
		var found = store.Certificates.Find( X509FindType.FindByThumbprint, thumbprint, validOnly: false );
		return found.Count > 0 ? found[0] : null;
	}
}
