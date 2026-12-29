using ACSSolutions.DynamicFirewallUpdater.Service;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class OldScheduledTasksTests
{
	private static string Task( string command, string? arguments = null, string? workingDirectory = null )
		=> $"""
			<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
			  <Actions Context="Author">
			    <Exec>
			      <Command>{command}</Command>
			      {( arguments is null ? "" : $"<Arguments>{arguments}</Arguments>" )}
			      {( workingDirectory is null ? "" : $"<WorkingDirectory>{workingDirectory}</WorkingDirectory>" )}
			    </Exec>
			  </Actions>
			</Task>
			""";

	[Fact]
	public void Finds_tasks_by_what_they_run_whatever_they_are_called()
	{
		// As "schtasks /Query /XML ONE" prints them: each task after a comment holding its full name
		var xml = $"""
			<?xml version="1.0" encoding="UTF-16"?>
			<Tasks>
			  <!-- \ACS Solutions\GitNanny -->
			  {Task( @"C:\Tools\GitNanny\GitNanny.exe" )}
			  <!-- \ACS Solutions\Update Azure SQL Server Firewalls -->
			  {Task( "DynamicFirewallUpdater.exe", workingDirectory: @"C:\Users\me\Programs\Dynamic Firewall Updater\bin" )}
			  <!-- \ACS Solutions\Update Azure Firewalls -->
			  {Task( "\"C:\\Program Files\\dotnet\\dotnet.exe\"", "DynamicFirewallUpdater.dll", @"C:\Program Files\ACS Solutions\DynamicFirewallUpdater\bin" )}
			  <!-- \Other\Mentions the name -->
			  {Task( "cmd.exe", "/c echo DynamicFirewallUpdater.exe" )}
			</Tasks>
			""";

		var found = OldScheduledTasks.FindIn( xml );

		Assert.Equal(
			[ @"\ACS Solutions\Update Azure SQL Server Firewalls", @"\ACS Solutions\Update Azure Firewalls" ],
			found.Select( task => task.Name )
		);
		Assert.Equal( "DynamicFirewallUpdater.exe", found[0].Command );
	}

	[Theory]
	[InlineData( "DynamicFirewallUpdater.exe", null, true )]
	[InlineData( @"C:\Tools\DynamicFirewallUpdater\DynamicFirewallUpdater.exe", null, true )]
	[InlineData( "\"C:\\Program Files\\x\\dynamicfirewallupdater.EXE\"", null, true )]
	[InlineData( "dotnet", "DynamicFirewallUpdater.dll", true )]
	[InlineData( @"C:\Program Files\dotnet\dotnet.exe", @"C:\x\DynamicFirewallUpdater.dll --config C:\y", true )]
	[InlineData( "dotnet.exe", "Other.dll", false )]
	[InlineData( "cmd.exe", "/c DynamicFirewallUpdater.exe", false )]
	[InlineData( "DynamicFirewallUpdaterOld.exe", null, false )]
	[InlineData( null, null, false )]
	public void Recognises_the_program( string? command, string? arguments, bool expected )
		=> Assert.Equal( expected, OldScheduledTasks.RunsUpdater( command, arguments ) );

	[Fact]
	public void No_tasks_is_none_found()
		=> Assert.Empty( OldScheduledTasks.FindIn( "<Tasks></Tasks>" ) );
}
