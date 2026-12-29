using System.ComponentModel.DataAnnotations;

namespace ACSSolutions.DynamicFirewallUpdater.Settings;

/// <summary>
/// The app registration the updater signs in as. Exactly one credential: a certificate in a store
/// (<see cref="CertificateThumbprint"/>), a certificate file (<see cref="CertificatePath"/>), or a client secret.
/// </summary>
public class ServicePrincipal : IValidatableObject
{
	/// <summary>
	/// The application (client) id.
	/// </summary>
	public Guid Id { get; set; }

	public string? Secret { get; set; }

	/// <summary>
	/// A certificate in the CurrentUser or (on Windows) LocalMachine "My" store.
	/// </summary>
	public string? CertificateThumbprint { get; set; }

	/// <summary>
	/// A PEM file holding the certificate and its private key, or a PFX (.pfx, .p12) file. A relative path is relative
	/// to the configuration directory.
	/// </summary>
	public string? CertificatePath { get; set; }

	/// <summary>
	/// The PFX file's password, if it has one.
	/// </summary>
	public string? CertificatePassword { get; set; }

	public IEnumerable<ValidationResult> Validate( ValidationContext validationContext )
	{
		if( Id == Guid.Empty )
			yield return new ValidationResult( "ServicePrincipal Id is required", [ nameof( Id ) ] );

		var credentials = new[] { Secret, CertificateThumbprint, CertificatePath }.Count( value => !string.IsNullOrWhiteSpace( value ) );
		if( credentials != 1 )
			yield return new ValidationResult(
				$"ServicePrincipal needs exactly one of {nameof( CertificateThumbprint )}, {nameof( CertificatePath )} or {nameof( Secret )} (found {credentials})",
				[ nameof( CertificateThumbprint ), nameof( CertificatePath ), nameof( Secret ) ]
			);

		if( !string.IsNullOrEmpty( CertificatePassword ) && string.IsNullOrWhiteSpace( CertificatePath ) )
			yield return new ValidationResult(
				$"{nameof( CertificatePassword )} is only used with {nameof( CertificatePath )}",
				[ nameof( CertificatePassword ) ]
			);
	}
}
