using Serilog.Events;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class FailureLogTests
{
	[Fact]
	public void A_repeated_failure_warns_once_then_counts_at_debug_and_logs_its_recovery()
	{
		var scope = $"Server rg/{Guid.NewGuid()}";
		var log = new FailureLog();

		using var capture = LogCapture.Start();
		log.Record( CheckResult.Failed( scope, "offline" ) );
		log.Record( CheckResult.Failed( scope, "offline" ) );
		log.Record( CheckResult.Failed( scope, "offline" ) );
		var recovered = new CheckResult();
		recovered.Succeed( scope );
		log.Record( recovered );

		var events = capture.Events.Where( e => e.RenderMessage().Contains( scope ) ).ToList();
		Assert.Equal(
			[ LogEventLevel.Warning, LogEventLevel.Debug, LogEventLevel.Debug, LogEventLevel.Information ],
			events.Select( e => e.Level )
		);
		Assert.Contains( "3 checks in a row", events[2].RenderMessage() );
		Assert.Contains( "after 3 failed checks", events[3].RenderMessage() );
		Assert.Empty( log.Failing );
	}

	[Fact]
	public void A_different_error_in_the_same_outage_doesnt_warn_again()
	{
		// As on squibble: the connection drops mid-request, then the name lookup fails
		var scope = $"Server rg/{Guid.NewGuid()}";
		var log = new FailureLog();

		using var capture = LogCapture.Start();
		log.Record( CheckResult.Failed( scope, "An error occurred while sending the request" ) );
		log.Record( CheckResult.Failed( scope, "No such host is known" ) );

		var events = capture.Events.Where( e => e.RenderMessage().Contains( scope ) ).ToList();
		Assert.Equal( [ LogEventLevel.Warning, LogEventLevel.Debug ], events.Select( e => e.Level ) );
		Assert.Contains( "No such host is known", events[1].RenderMessage() );
	}

	[Fact]
	public void A_failure_after_a_recovery_warns_again()
	{
		var scope = $"Server rg/{Guid.NewGuid()}";
		var log = new FailureLog();
		var recovered = new CheckResult();
		recovered.Succeed( scope );

		using var capture = LogCapture.Start();
		log.Record( CheckResult.Failed( scope, "offline" ) );
		log.Record( recovered );
		log.Record( CheckResult.Failed( scope, "offline" ) );

		Assert.Equal( 2, capture.Events.Count( e => e.Level == LogEventLevel.Warning && e.RenderMessage().Contains( scope ) ) );
	}

	[Fact]
	public void A_scope_that_wasnt_reached_isnt_reported_as_recovered()
	{
		var scope = $"Server rg/{Guid.NewGuid()}";
		var log = new FailureLog();
		log.Record( CheckResult.Failed( scope, "403" ) );

		// The next check failed earlier, at the public address, so never reached the server
		log.Record( CheckResult.Failed( CheckResult.AddressScope, "offline" ) );

		Assert.Equal( 1, log.Failing[scope] );
	}
}
