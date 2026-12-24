using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Azure.Identity;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class CredentialsTests
{
	private static Settings.Directory With( Action<Settings.ServicePrincipal> credential )
	{
		var principal = new Settings.ServicePrincipal { Id = Guid.NewGuid() };
		credential( principal );
		return new Settings.Directory { Id = Guid.NewGuid(), ServicePrincipal = principal };
	}

	[Theory]
	[InlineData( "ab cd ef 01", "ABCDEF01" )]
	[InlineData( "‎abcdef01", "ABCDEF01" )]
	[InlineData( "ABCDEF01", "ABCDEF01" )]
	public void Thumbprints_are_normalised( string input, string expected )
		=> Assert.Equal( expected, Credentials.NormaliseThumbprint( input ) );

	[Fact]
	public void Linux_searches_only_the_current_users_store()
	{
		if( OperatingSystem.IsWindows() )
			Assert.Equal( [ StoreLocation.CurrentUser, StoreLocation.LocalMachine ], Credentials.StoreLocations );
		else
			Assert.Equal( [ StoreLocation.CurrentUser ], Credentials.StoreLocations );
	}

	[Fact]
	public void A_missing_thumbprint_is_credential_unavailable()
	{
		var ex = Assert.Throws<CredentialUnavailableException>(
			() => Credentials.Create( With( p => p.CertificateThumbprint = "00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 00 11 22 33" ), "." )
		);
		Assert.Contains( "00112233445566778899AABBCCDDEEFF00112233", ex.Message );
	}

	[Fact]
	public void A_pem_file_relative_to_the_config_directory_makes_a_certificate_credential()
	{
		var directory = Directory.CreateTempSubdirectory( "dfu-cert-" );
		try
		{
			using var key = RSA.Create( 2048 );
			using var certificate = new CertificateRequest( "CN=dfu test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 )
				.CreateSelfSigned( DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays( 1 ) );
			File.WriteAllText( Path.Combine( directory.FullName, "dfu.pem" ), certificate.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem() );

			var credential = Credentials.Create( With( p => p.CertificatePath = "dfu.pem" ), directory.FullName );

			Assert.IsType<ClientCertificateCredential>( credential );
		}
		finally
		{
			directory.Delete( recursive: true );
		}
	}

	[Fact]
	public void A_missing_certificate_file_is_credential_unavailable()
	{
		var ex = Assert.Throws<CredentialUnavailableException>(
			() => Credentials.Create( With( p => p.CertificatePath = "missing.pem" ), Path.GetTempPath() )
		);
		Assert.Contains( "missing.pem", ex.Message );
	}

	[Fact]
	public void A_secret_makes_a_secret_credential()
		=> Assert.IsType<ClientSecretCredential>( Credentials.Create( With( p => p.Secret = "s" ), "." ) );
}
