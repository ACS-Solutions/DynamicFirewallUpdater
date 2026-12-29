using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Time.Testing;

using Serilog.Events;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public sealed class CertificateExpiryTests : IDisposable
{
	private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory( "dfu-expiry-" );
	private readonly DateTimeOffset _now = new( 2026, 12, 29, 9, 0, 0, TimeSpan.Zero );

	public void Dispose()
		=> _directory.Delete( recursive: true );

	private List<LogEvent> Check( Guid tenant, Action<Settings.ServicePrincipal> credential )
	{
		var settings = TestSettings.With( ( tenant, [ "a" ] ) );
		var principal = settings.Azure.Directories[0].ServicePrincipal;
		principal.Secret = null;
		credential( principal );

		using var capture = LogCapture.Start();
		new CertificateExpiry( settings, _directory.FullName, new FakeTimeProvider( _now ) ).Check();
		return capture.Events.Where( e => e.RenderMessage().Contains( tenant.ToString() ) ).ToList();
	}

	private void WriteCertificate( double daysLeft )
	{
		using var key = RSA.Create( 2048 );
		using var certificate = new CertificateRequest( "CN=dfu test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 )
			.CreateSelfSigned( _now.AddDays( -400 ), _now.AddDays( daysLeft ) );
		File.WriteAllText( Path.Combine( _directory.FullName, "dfu.pem" ), certificate.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem() );
	}

	[Theory]
	[InlineData( 29, "in 29 days" )]
	[InlineData( 30, "in 30 days" )]
	[InlineData( -1, "expired on 2026-12-28" )]
	public void Warns_within_thirty_days_naming_the_tenant_and_the_command( double daysLeft, string expected )
	{
		WriteCertificate( daysLeft );

		var warning = Assert.Single( Check( Guid.NewGuid(), p => p.CertificatePath = "dfu.pem" ) );

		Assert.Equal( LogEventLevel.Warning, warning.Level );
		Assert.Contains( expected, warning.RenderMessage() );
		Assert.Contains( "-RenewCertificate", warning.RenderMessage() );
	}

	[Fact]
	public void Says_nothing_with_longer_left()
	{
		WriteCertificate( 31 );
		Assert.Empty( Check( Guid.NewGuid(), p => p.CertificatePath = "dfu.pem" ) );
	}

	[Fact]
	public void Says_nothing_about_a_secret_or_a_certificate_it_cant_read()
	{
		Assert.Empty( Check( Guid.NewGuid(), p => p.Secret = "x" ) );
		Assert.Empty( Check( Guid.NewGuid(), p => p.CertificatePath = "missing.pem" ) );
	}
}
