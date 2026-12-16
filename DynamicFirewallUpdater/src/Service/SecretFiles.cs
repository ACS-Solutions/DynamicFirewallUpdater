namespace ACSSolutions.DynamicFirewallUpdater.Service;

/// <summary>
/// The files the service reads that hold a secret: the settings file, if it holds a client secret or a certificate
/// password, and each certificate file with its private key. <c>install</c> warns if others can read them (#19).
/// </summary>
internal static class SecretFiles
{
	public sealed record SecretFile( string Path, string Holds );

	public static IReadOnlyList<SecretFile> Find( ServicePlan plan )
	{
		var files = new List<SecretFile>();
		var principals = plan.Settings.Azure.Directories.Select( directory => directory.ServicePrincipal ).ToList();

		if( principals.Any( p => !string.IsNullOrEmpty( p.Secret ) || !string.IsNullOrEmpty( p.CertificatePassword ) ) )
			files.Add( new SecretFile( plan.SettingsFile, "a client secret or certificate password" ) );

		files.AddRange(
			principals
				.Where( p => !string.IsNullOrWhiteSpace( p.CertificatePath ) )
				.Select( p => Path.GetFullPath( Path.Combine( plan.ConfigDirectory, p.CertificatePath! ) ) )
				.Distinct( StringComparer.Ordinal )
				.Select( path => new SecretFile( path, "a certificate's private key" ) )
		);

		return files.Where( file => File.Exists( file.Path ) ).ToList();
	}

	/// <summary>
	/// Linux: warns about each secret file that its group or other users can read, and offers to make it readable by
	/// its owner only. The user unit runs as that owner, so it can still read it.
	/// </summary>
	public static void CheckUnixPermissions( ServicePlan plan )
	{
		if( OperatingSystem.IsWindows() )
			return;

		const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;
		foreach( var file in Find( plan ) )
		{
			var mode = File.GetUnixFileMode( file.Path );
			if( ( mode & Others ) == 0 )
				continue;

			Console.WriteLine( $"Warning: {file.Path} holds {file.Holds}, and other users can read it (mode {Octal( mode )})." );
			if( ServiceCli.Confirm( "  Make it readable by you only (mode 600)?" ) )
			{
				File.SetUnixFileMode( file.Path, UnixFileMode.UserRead | UnixFileMode.UserWrite );
				Console.WriteLine( "  Done." );
			}
			else
			{
				Console.WriteLine( $"  To restrict it: chmod 600 '{file.Path}'" );
			}
		}
	}

	internal static string Octal( UnixFileMode mode )
		=> Convert.ToString( (int) mode & 0x1FF, 8 ).PadLeft( 3, '0' );
}
