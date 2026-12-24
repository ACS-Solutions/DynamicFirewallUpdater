using Serilog;

namespace ACSSolutions.DynamicFirewallUpdater;

/// <summary>
/// Logs failures without filling the log while one lasts: a new failure is a warning, and while that part keeps
/// failing, each check is only a Debug line with a count, even if the error changes (a dropping network gives one error,
/// then another: seen on squibble, 24 Dec 2026). The recovery is one Information line. An offline laptop checking every two
/// minutes would otherwise log a warning per check per server.
/// </summary>
internal sealed class FailureLog
{
	private readonly Dictionary<string, (string Error, int Count)> _failing = new( StringComparer.Ordinal );

	public void Record( CheckResult result )
	{
		foreach( var failure in result.Failures )
		{
			if( _failing.TryGetValue( failure.Scope, out var previous ) )
			{
				_failing[failure.Scope] = ( failure.Error, previous.Count + 1 );
				Log.Debug( "{Scope}: still failing ({Count} checks in a row): {Error}", failure.Scope, previous.Count + 1, failure.Error );
			}
			else
			{
				_failing[failure.Scope] = ( failure.Error, 1 );
				Log.Warning( "{Scope}: {Error}", failure.Scope, failure.Error );
			}
		}

		foreach( var scope in result.Succeeded )
		{
			if( _failing.Remove( scope, out var previous ) )
				Log.Information( "{Scope}: working again, after {Count} failed checks", scope, previous.Count );
		}
	}

	/// <summary>
	/// Scopes now failing, with how many checks in a row.
	/// </summary>
	public IReadOnlyDictionary<string, int> Failing
		=> _failing.ToDictionary( pair => pair.Key, pair => pair.Value.Count );
}
