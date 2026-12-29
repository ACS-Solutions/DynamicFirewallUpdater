using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Azure.Core;
using Azure.Identity;

namespace ACSSolutions.DynamicFirewallUpdater;

internal static class Credentials
{
	/// <summary>
	/// The credential a directory's service principal signs in with.
	/// </summary>
	/// <param name="configDirectory">What a relative <c>CertificatePath</c> is relative to.</param>
	/// <exception cref="CredentialUnavailableException">The certificate can't be found or read.</exception>
	public static TokenCredential Create( Settings.Directory directory, string configDirectory )
	{
		var tenantId = directory.Id.ToString();
		var principal = directory.ServicePrincipal;
		var clientId = principal.Id.ToString();

		return LoadCertificate( directory, configDirectory ) is { } certificate
			? new ClientCertificateCredential( tenantId, clientId, certificate )
			: new ClientSecretCredential( tenantId, clientId, principal.Secret );
	}

	/// <summary>
	/// The certificate a directory signs in with, or null if it uses a client secret.
	/// </summary>
	/// <exception cref="CredentialUnavailableException">The certificate can't be found or read.</exception>
	public static X509Certificate2? LoadCertificate( Settings.Directory directory, string configDirectory )
	{
		var principal = directory.ServicePrincipal;

		if( !string.IsNullOrWhiteSpace( principal.CertificateThumbprint ) )
			return FindInStore( principal.CertificateThumbprint );

		return string.IsNullOrWhiteSpace( principal.CertificatePath )
			? null
			: LoadFile( Path.Combine( configDirectory, principal.CertificatePath ), principal.CertificatePassword );
	}

	/// <summary>
	/// The stores searched for a thumbprint. .NET on Linux has no LocalMachine "My" store (opening it throws), so there
	/// only CurrentUser's is searched.
	/// </summary>
	public static IEnumerable<StoreLocation> StoreLocations
		=> OperatingSystem.IsWindows() ? [ StoreLocation.CurrentUser, StoreLocation.LocalMachine ] : [ StoreLocation.CurrentUser ];

	/// <summary>
	/// A thumbprint as hex digits only: one copied from the certificate dialog can carry spaces or an invisible
	/// left-to-right mark.
	/// </summary>
	public static string NormaliseThumbprint( string thumbprint )
		=> new( thumbprint.Where( Uri.IsHexDigit ).Select( char.ToUpperInvariant ).ToArray() );

	private static X509Certificate2 FindInStore( string thumbprint )
	{
		var normalised = NormaliseThumbprint( thumbprint );

		foreach( var location in StoreLocations )
		{
			using var store = new X509Store( StoreName.My, location );
			try
			{
				store.Open( OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly );
			}
			catch( CryptographicException )
			{
				// The store doesn't exist yet (on Linux, until a certificate is first added): nothing to find in it
				continue;
			}
			// validOnly: false, so that self-signed certificates are found
			var found = store.Certificates.Find( X509FindType.FindByThumbprint, normalised, validOnly: false );
			if( found.Count > 0 )
				return RequireUsableKey( found[0], $"the {location} My store" );
		}

		throw new CredentialUnavailableException(
			$"Certificate {normalised} not found in the {string.Join( " or ", StoreLocations )} My store"
		);
	}

	/// <summary>
	/// Checks the private key can be used now, so that a service account without access to it gets a plain message
	/// rather than a sign-in failure later (#19: install grants that access).
	/// </summary>
	private static X509Certificate2 RequireUsableKey( X509Certificate2 certificate, string where )
	{
		if( !certificate.HasPrivateKey )
			throw new CredentialUnavailableException( $"Certificate {certificate.Thumbprint} in {where} has no private key" );

		try
		{
			using var rsa = certificate.GetRSAPrivateKey();
			if( rsa is not null )
			{
				rsa.SignData( [ 0 ], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 );
				return certificate;
			}

			using var ecdsa = certificate.GetECDsaPrivateKey();
			ecdsa?.SignData( [ 0 ], HashAlgorithmName.SHA256 );
			return certificate;
		}
		catch( CryptographicException ex )
		{
			throw new CredentialUnavailableException(
				$"Certificate {certificate.Thumbprint} is in {where}, but this account ({Environment.UserDomainName}\\{Environment.UserName}) can't use its private key: {ex.Message}"
			);
		}
	}

	private static X509Certificate2 LoadFile( string path, string? password )
	{
		try
		{
			var extension = Path.GetExtension( path );
			return extension.Equals( ".pfx", StringComparison.OrdinalIgnoreCase ) || extension.Equals( ".p12", StringComparison.OrdinalIgnoreCase )
				? X509CertificateLoader.LoadPkcs12FromFile( path, password )
				: X509Certificate2.CreateFromPemFile( path );
		}
		catch( Exception ex ) when( ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException )
		{
			throw new CredentialUnavailableException( $"Can't read certificate file '{path}': {ex.Message}" );
		}
	}
}
