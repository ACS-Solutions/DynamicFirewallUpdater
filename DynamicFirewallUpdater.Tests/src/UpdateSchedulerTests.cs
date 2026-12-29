using ACSSolutions.DynamicFirewallUpdater.Hosting;

using Microsoft.Extensions.Time.Testing;

using Xunit;

namespace ACSSolutions.DynamicFirewallUpdater.Tests;

public class UpdateSchedulerTests
{
	private sealed class FakeCheck : IFirewallCheck
	{
		private int _count;

		public int Count
			=> Volatile.Read( ref _count );

		/// <summary>
		/// What each check does; by default it succeeds.
		/// </summary>
		public Func<CancellationToken, Task<CheckResult>> Behaviour { get; set; } = _ => Task.FromResult( new CheckResult() );

		public Task<CheckResult> CheckAsync( CancellationToken cancellationToken )
		{
			Interlocked.Increment( ref _count );
			return Behaviour( cancellationToken );
		}
	}

	private sealed class FakeNetwork : INetworkChanges
	{
		public event EventHandler? Changed;

		public void Change()
			=> Changed?.Invoke( this, EventArgs.Empty );
	}

	private sealed class Running : IAsyncDisposable
	{
		public FakeTimeProvider Time { get; } = new( new DateTimeOffset( 2026, 12, 15, 9, 0, 0, TimeSpan.Zero ) );
		public FakeCheck Check { get; } = new();
		public FakeNetwork Network { get; } = new();
		public UpdateScheduler Scheduler { get; }

		public Running( int intervalSeconds = 120, int timeoutSeconds = 60 )
			=> Scheduler = new UpdateScheduler(
				Check,
				new Settings.Schedule { IntervalSeconds = intervalSeconds, TimeoutSeconds = timeoutSeconds },
				Time,
				Network
			);

		public async Task StartAsync()
		{
			await Scheduler.StartAsync( TestContext.Current.CancellationToken );
			await Until( () => Check.Count == 1 );
		}

		/// <summary>
		/// Moves the fake clock on a second at a time, letting the scheduler run between steps, as real time would.
		/// </summary>
		public async Task AdvanceAsync( TimeSpan span )
		{
			for( var moved = TimeSpan.Zero; moved < span; moved += TimeSpan.FromSeconds( 1 ) )
			{
				Time.Advance( TimeSpan.FromSeconds( 1 ) );
				await Settle();
			}
		}

		public async ValueTask DisposeAsync()
		{
			using var timeout = new CancellationTokenSource( TimeSpan.FromSeconds( 5 ) );
			await Scheduler.StopAsync( timeout.Token );
		}
	}

	/// <summary>
	/// Lets continuations the fake clock released run on the thread pool.
	/// </summary>
	private static async Task Settle()
	{
		for( var i = 0; i < 5; i++ )
			await Task.Delay( 1, TestContext.Current.CancellationToken );
	}

	private static async Task Until( Func<bool> condition )
	{
		var deadline = DateTime.UtcNow.AddSeconds( 5 );
		while( !condition() )
		{
			if( DateTime.UtcNow > deadline )
				Assert.Fail( "Timed out waiting for the scheduler" );
			await Task.Delay( 5, TestContext.Current.CancellationToken );
		}
	}

	[Fact]
	public async Task Checks_at_start_and_then_every_interval()
	{
		await using var run = new Running( intervalSeconds: 120 );
		await run.StartAsync();

		await run.AdvanceAsync( TimeSpan.FromSeconds( 119 ) );
		Assert.Equal( 1, run.Check.Count );

		await run.AdvanceAsync( TimeSpan.FromSeconds( 1 ) );
		await Until( () => run.Check.Count == 2 );

		await run.AdvanceAsync( TimeSpan.FromSeconds( 120 ) );
		await Until( () => run.Check.Count == 3 );
	}

	[Fact]
	public async Task Checks_ten_seconds_after_the_network_changes()
	{
		await using var run = new Running();
		await run.StartAsync();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 30 ) );

		run.Network.Change();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 9 ) );
		Assert.Equal( 1, run.Check.Count );

		await run.AdvanceAsync( TimeSpan.FromSeconds( 1 ) );
		await Until( () => run.Check.Count == 2 );
	}

	[Fact]
	public async Task Each_network_change_restarts_the_settling_delay()
	{
		await using var run = new Running();
		await run.StartAsync();

		run.Network.Change();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 8 ) );
		run.Network.Change();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 8 ) );
		Assert.Equal( 1, run.Check.Count );

		await run.AdvanceAsync( TimeSpan.FromSeconds( 2 ) );
		await Until( () => run.Check.Count == 2 );
	}

	[Fact]
	public async Task A_check_after_a_network_change_resets_the_interval()
	{
		await using var run = new Running( intervalSeconds: 120 );
		await run.StartAsync();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 50 ) );
		run.Network.Change();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 10 ) );
		await Until( () => run.Check.Count == 2 );

		// The next is an interval after that check (at 60 s), not at 120 s
		await run.AdvanceAsync( TimeSpan.FromSeconds( 119 ) );
		Assert.Equal( 2, run.Check.Count );
		await run.AdvanceAsync( TimeSpan.FromSeconds( 1 ) );
		await Until( () => run.Check.Count == 3 );
	}

	[Fact]
	public async Task Waking_from_sleep_checks_once_straight_away()
	{
		await using var run = new Running( intervalSeconds: 120 );
		await run.StartAsync();
		await run.AdvanceAsync( TimeSpan.FromSeconds( 30 ) );

		// Asleep for an hour: the clock jumps in one go
		run.Time.Advance( TimeSpan.FromHours( 1 ) );
		await Until( () => run.Check.Count == 2 );
		await Settle();

		Assert.Equal( 2, run.Check.Count );
	}

	[Fact]
	public async Task A_check_that_throws_is_logged_and_the_schedule_carries_on()
	{
		await using var run = new Running( intervalSeconds: 60 );
		run.Check.Behaviour = _ => throw new InvalidOperationException( "bug" );
		await run.StartAsync();

		await run.AdvanceAsync( TimeSpan.FromSeconds( 60 ) );
		await Until( () => run.Check.Count == 2 );

		Assert.Equal( 2, run.Scheduler.Failures.Failing[CheckResult.CheckScope] );
		Assert.False( run.Scheduler.ExecuteTask!.IsCompleted );
	}

	[Fact]
	public async Task A_failed_check_is_retried_at_the_next_interval_and_its_recovery_recorded()
	{
		await using var run = new Running( intervalSeconds: 60 );
		var failing = true;
		run.Check.Behaviour = _ => Task.FromResult( failing ? CheckResult.Failed( CheckResult.AddressScope, "offline" ) : Succeeded() );
		await run.StartAsync();
		await Until( () => run.Scheduler.Failures.Failing.ContainsKey( CheckResult.AddressScope ) );

		failing = false;
		await run.AdvanceAsync( TimeSpan.FromSeconds( 60 ) );
		await Until( () => run.Check.Count == 2 );
		await Until( () => run.Scheduler.Failures.Failing.Count == 0 );

		static CheckResult Succeeded()
		{
			var result = new CheckResult();
			result.Succeed( CheckResult.AddressScope );
			return result;
		}
	}

	[Fact]
	public async Task A_check_that_overruns_is_abandoned_and_no_second_one_runs_beside_it()
	{
		await using var run = new Running( intervalSeconds: 60, timeoutSeconds: 30 );
		// Ignores cancellation and never finishes
		var never = new TaskCompletionSource<CheckResult>();
		run.Check.Behaviour = _ => never.Task;
		await run.StartAsync();

		await run.AdvanceAsync( TimeSpan.FromSeconds( 30 ) );
		await Until( () => run.Scheduler.Failures.Failing.ContainsKey( CheckResult.CheckScope ) );

		// The next falls due while the abandoned one is still running: it's skipped
		await run.AdvanceAsync( TimeSpan.FromSeconds( 60 ) );
		await Settle();
		Assert.Equal( 1, run.Check.Count );

		// Once it ends, checks resume
		never.SetResult( new CheckResult() );
		await run.AdvanceAsync( TimeSpan.FromSeconds( 60 ) );
		await Until( () => run.Check.Count == 2 );
	}

	[Fact]
	public async Task The_daily_check_runs_at_start_and_a_day_later_and_its_failure_stops_nothing()
	{
		var time = new FakeTimeProvider( new DateTimeOffset( 2026, 12, 15, 9, 0, 0, TimeSpan.Zero ) );
		var check = new FakeCheck();
		var daily = 0;
		using var scheduler = new UpdateScheduler( check, new Settings.Schedule(), time, new FakeNetwork(), () =>
		{
			Interlocked.Increment( ref daily );
			throw new InvalidOperationException( "bug" );
		} );
		await scheduler.StartAsync( TestContext.Current.CancellationToken );
		await Until( () => check.Count == 1 );
		Assert.Equal( 1, Volatile.Read( ref daily ) );

		time.Advance( TimeSpan.FromHours( 23 ) );
		await Until( () => check.Count == 2 );
		Assert.Equal( 1, Volatile.Read( ref daily ) );

		await Settle();
		time.Advance( TimeSpan.FromHours( 1 ) );
		await Until( () => Volatile.Read( ref daily ) == 2 );
		await Until( () => check.Count == 3 );
		await scheduler.StopAsync( TestContext.Current.CancellationToken );
	}

	[Fact]
	public async Task Stops_promptly()
	{
		var run = new Running();
		await run.StartAsync();

		var stop = run.DisposeAsync().AsTask();

		Assert.Same( stop, await Task.WhenAny( stop, Task.Delay( TimeSpan.FromSeconds( 5 ), TestContext.Current.CancellationToken ) ) );
		Assert.True( run.Scheduler.ExecuteTask!.IsCompletedSuccessfully );
	}
}
