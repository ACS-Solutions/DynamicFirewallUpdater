using Microsoft.Extensions.Hosting;

using Serilog;

namespace ACSSolutions.DynamicFirewallUpdater.Hosting;

/// <summary>
/// Runs checks while running as a service or with <c>--schedule</c> (#19): one at start, then every
/// <see cref="Settings.Schedule.Interval"/>, and soon after the network changes. Nothing that goes wrong in a check
/// stops it: failures are logged through <see cref="FailureLog"/> and the next check runs on time.
/// </summary>
internal sealed class UpdateScheduler(
	IFirewallCheck check,
	Settings.Schedule schedule,
	TimeProvider time,
	INetworkChanges network,
	Action? daily = null
) : BackgroundService
{
	/// <summary>
	/// How long after the last network change a check runs: addresses often change several times in a few seconds
	/// while a connection comes up.
	/// </summary>
	public static readonly TimeSpan NetworkSettleDelay = TimeSpan.FromSeconds( 10 );

	/// <summary>
	/// The longest the scheduler waits before looking at the clock again. Timers don't count time asleep, so after the
	/// machine wakes an interval's timer could still have most of its time to run; the wall clock does count it.
	/// </summary>
	public static readonly TimeSpan ClockSlice = TimeSpan.FromSeconds( 15 );

	private static readonly TimeSpan DailyInterval = TimeSpan.FromDays( 1 );

	private readonly FailureLog _failures = new();
	private readonly Lock _lock = new();
	private DateTimeOffset? _networkChangedAt;
	private TaskCompletionSource _wake = NewWake();
	private Task? _running;

	/// <summary>
	/// Checks started so far.
	/// </summary>
	public int ChecksStarted { get; private set; }

	internal FailureLog Failures
		=> _failures;

	protected override async Task ExecuteAsync( CancellationToken stoppingToken )
	{
		Log.Information(
			"Checking every {Interval} and when the network changes; each check limited to {Timeout}",
			// As text: Serilog quotes a TimeSpan even with :lj (seen on squibble, 24 Dec 2026)
			schedule.Interval.ToString(), schedule.Timeout.ToString()
		);

		network.Changed += OnNetworkChanged;
		try
		{
			// The first check runs at once
			var due = time.GetUtcNow();
			var dailyDue = due;

			while( !stoppingToken.IsCancellationRequested )
			{
				// Read the network state, and the signal that it changes again, together: a change from here on wakes the wait
				var ( networkDue, wake ) = NetworkState();
				var now = time.GetUtcNow();

				if( now >= dailyDue )
				{
					dailyDue = now + DailyInterval;
					RunDaily();
				}

				if( now >= due || networkDue is not null && now >= networkDue )
				{
					if( networkDue is not null && now >= networkDue )
						Log.Debug( "Network changed: checking now" );
					ClearNetworkChange();

					var started = now;
					await RunCheckAsync( stoppingToken );

					// The next check is an interval after this one started. One that fell due while it ran is skipped,
					// not run straight after.
					now = time.GetUtcNow();
					due = started + schedule.Interval;
					while( due <= now )
						due += schedule.Interval;
					continue;
				}

				var wait = Min( due - now, ClockSlice );
				if( networkDue is not null )
					wait = Min( wait, networkDue.Value - now );
				await WaitAsync( wait, wake, stoppingToken );
			}
		}
		catch( OperationCanceledException ) when( stoppingToken.IsCancellationRequested )
		{
			// Stopping
		}
		finally
		{
			network.Changed -= OnNetworkChanged;
		}
	}

	private void RunDaily()
	{
		try
		{
			daily?.Invoke();
		}
		catch( Exception ex )
		{
			// As with a check, never a reason to stop
			Log.Warning( "The daily check failed: {Error}", ex.Message );
		}
	}

	private async Task RunCheckAsync( CancellationToken stoppingToken )
	{
		if( _running is { IsCompleted: false } )
		{
			// The last check was abandoned at its time limit but hasn't ended: don't start a second alongside it
			Log.Warning( "{Scope}: the last check is still running after its time limit; skipping this one", CheckResult.CheckScope );
			return;
		}

		ChecksStarted++;
		using var timeout = new CancellationTokenSource( schedule.Timeout, time );
		using var linked = CancellationTokenSource.CreateLinkedTokenSource( stoppingToken, timeout.Token );

		CheckResult result;
		try
		{
			var running = check.CheckAsync( linked.Token );
			_running = running;
			result = await running.WaitAsync( schedule.Timeout, time, stoppingToken );
			result.Succeed( CheckResult.CheckScope );
		}
		catch( OperationCanceledException ) when( stoppingToken.IsCancellationRequested )
		{
			throw;
		}
		catch( Exception ex ) when( ex is TimeoutException or OperationCanceledException )
		{
			result = CheckResult.Failed( CheckResult.CheckScope, $"abandoned after its time limit of {schedule.Timeout}" );
		}
		catch( Exception ex )
		{
			// A fault in the check itself, not one it reported: still never stop the scheduler
			result = CheckResult.Failed( CheckResult.CheckScope, $"failed unexpectedly: {ex.GetType().Name}: {ex.Message}" );
		}

		_failures.Record( result );
	}

	private void OnNetworkChanged( object? sender, EventArgs e )
	{
		lock( _lock )
		{
			// Each change restarts the settling delay
			_networkChangedAt = time.GetUtcNow();
			_wake.TrySetResult();
		}
	}

	/// <summary>
	/// When a check is due because the network changed (null if it hasn't), and a task that completes when it next
	/// changes.
	/// </summary>
	private ( DateTimeOffset? NetworkDue, Task Wake ) NetworkState()
	{
		lock( _lock )
		{
			if( _wake.Task.IsCompleted )
				_wake = NewWake();
			return ( _networkChangedAt + NetworkSettleDelay, _wake.Task );
		}
	}

	private void ClearNetworkChange()
	{
		lock( _lock )
		{
			_networkChangedAt = null;
		}
	}

	/// <summary>
	/// Waits for <paramref name="wait"/>, or less if the network changes.
	/// </summary>
	private async Task WaitAsync( TimeSpan wait, Task wake, CancellationToken stoppingToken )
	{
		using var cancelDelay = CancellationTokenSource.CreateLinkedTokenSource( stoppingToken );
		var delay = Task.Delay( wait, time, cancelDelay.Token );
		await Task.WhenAny( delay, wake ).ConfigureAwait( false );
		cancelDelay.Cancel();
		stoppingToken.ThrowIfCancellationRequested();
	}

	private static TaskCompletionSource NewWake()
		=> new( TaskCreationOptions.RunContinuationsAsynchronously );

	private static TimeSpan Min( TimeSpan a, TimeSpan b )
		=> a < b ? a : b;
}
