using System.Net.NetworkInformation;

namespace ACSSolutions.DynamicFirewallUpdater.Hosting;

/// <summary>
/// Tells the scheduler that the machine's network addresses have changed.
/// </summary>
internal interface INetworkChanges
{
	event EventHandler? Changed;
}

/// <summary>
/// The operating system's notice of an address change: a new Wi-Fi network, a VPN connecting or dropping, waking from
/// sleep. Raised on Windows and Linux alike.
/// </summary>
internal sealed class SystemNetworkChanges : INetworkChanges
{
	public event EventHandler? Changed
	{
		add
		{
			lock( _lock )
			{
				if( _changed is null )
					NetworkChange.NetworkAddressChanged += OnAddressChanged;
				_changed += value;
			}
		}
		remove
		{
			lock( _lock )
			{
				_changed -= value;
				if( _changed is null )
					NetworkChange.NetworkAddressChanged -= OnAddressChanged;
			}
		}
	}

	private readonly Lock _lock = new();
	private EventHandler? _changed;

	private void OnAddressChanged( object? sender, EventArgs e )
		=> _changed?.Invoke( this, e );
}
