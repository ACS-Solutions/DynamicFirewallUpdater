namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// What one check did. A <em>scope</em> is the part of a check that can fail on its own: finding the public address,
/// signing in to a directory, or one SQL server.
/// </summary>
internal sealed class CheckResult
{
	public const string AddressScope = "Public IP address";

	public const string CheckScope = "Check";

	public static string DirectoryScope( Guid directory )
		=> $"Directory {directory}";

	public static string ServerScope( SqlServerRef server )
		=> $"Server {server}";

	private readonly List<CheckFailure> _failures = [];
	private readonly List<string> _succeeded = [];

	public IReadOnlyList<CheckFailure> Failures
		=> _failures;

	/// <summary>
	/// Scopes that worked this time.
	/// </summary>
	public IReadOnlyList<string> Succeeded
		=> _succeeded;

	public int Created { get; set; }

	public int Updated { get; set; }

	public int Unchanged { get; set; }

	public bool Success
		=> _failures.Count == 0;

	public void Fail( string scope, string error )
		=> _failures.Add( new CheckFailure( scope, error ) );

	public void Succeed( string scope )
		=> _succeeded.Add( scope );

	public static CheckResult Failed( string scope, string error )
	{
		var result = new CheckResult();
		result.Fail( scope, error );
		return result;
	}
}

internal sealed record CheckFailure( string Scope, string Error );
