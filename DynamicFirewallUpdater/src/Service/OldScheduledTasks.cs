using System.Xml.Linq;

namespace ACSSolutions.DynamicFirewallUpdater.Service;

/// <summary>
/// Scheduled tasks that run this program: the way it was run before the service (#19). Found by what they run, not
/// by name: a task made from the repository's old XML is "\ACS Solutions\Update Azure Firewalls", but one made by hand
/// or from an older copy can be called anything (on one machine, "Update Azure SQL Server Firewalls").
/// </summary>
internal static class OldScheduledTasks
{
	public sealed record Found( string Name, string Command );

	/// <summary>
	/// The tasks in the output of <c>schtasks /Query /XML ONE</c> that run this program: a <c>&lt;Tasks&gt;</c>
	/// document in which each <c>&lt;Task&gt;</c> follows a comment holding its full name. Its element names are the
	/// same in every Windows language, unlike <c>schtasks</c>' other formats.
	/// </summary>
	/// <exception cref="System.Xml.XmlException">The output isn't XML.</exception>
	public static IReadOnlyList<Found> FindIn( string tasksXml )
	{
		var found = new List<Found>();
		string? name = null;

		foreach( var node in XDocument.Parse( tasksXml ).Root?.Nodes() ?? [] )
		{
			if( node is XComment comment )
			{
				name = comment.Value.Trim();
				continue;
			}

			if( node is not XElement task || name is null )
				continue;

			var exec = task.Descendants()
				.Where( element => element.Name.LocalName == "Exec" )
				.Select( element => ( Command: Child( element, "Command" ), Arguments: Child( element, "Arguments" ) ) )
				.FirstOrDefault( action => RunsUpdater( action.Command, action.Arguments ) );

			if( exec.Command is not null )
				found.Add( new Found( name, $"{exec.Command} {exec.Arguments}".Trim() ) );
			name = null;
		}

		return found;
	}

	/// <summary>
	/// Runs <c>DynamicFirewallUpdater.exe</c> (by any path, or none, from its working directory), or
	/// <c>dotnet DynamicFirewallUpdater.dll</c>.
	/// </summary>
	internal static bool RunsUpdater( string? command, string? arguments )
	{
		var file = FileName( command );
		if( file.Equals( $"{AppInfo.Name}.exe", StringComparison.OrdinalIgnoreCase ) || file.Equals( AppInfo.Name, StringComparison.OrdinalIgnoreCase ) )
			return true;

		return ( file.Equals( "dotnet.exe", StringComparison.OrdinalIgnoreCase ) || file.Equals( "dotnet", StringComparison.OrdinalIgnoreCase ) )
			&& ( arguments ?? "" ).Contains( $"{AppInfo.Name}.dll", StringComparison.OrdinalIgnoreCase );
	}

	/// <summary>
	/// The file name of a Windows command, quoted or not. Split by hand: on Linux, where the tests also run,
	/// <see cref="Path.GetFileName(string)"/> doesn't treat a backslash as a separator.
	/// </summary>
	private static string FileName( string? command )
	{
		var path = ( command ?? "" ).Trim().Trim( '"' );
		return path[( path.LastIndexOfAny( [ '\\', '/' ] ) + 1 )..];
	}

	private static string? Child( XElement element, string name )
		=> element.Elements().FirstOrDefault( child => child.Name.LocalName == name )?.Value.Trim();
}
