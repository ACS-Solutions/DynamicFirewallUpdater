using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

using Flurl.Http;

using Serilog;

namespace ACSSolutions.DynamicFirewallUpdater;

internal interface IPublicAddressSource
{
	/// <summary>
	/// The range of addresses this machine's traffic to Azure may come from.
	/// </summary>
	Task<IpRange> GetAsync( CancellationToken cancellationToken );
}

/// <summary>
/// Finds the public IP address from api.ipify.org, and widens it to a block when the network looks like carrier-grade
/// NAT (CGNAT), which can send one session's traffic from several addresses in a range.
/// </summary>
internal sealed class PublicAddressSource( Settings.CGNAT settings ) : IPublicAddressSource
{
	public const string LookupUrl = "https://api.ipify.org";

	private static readonly TimeSpan PingTimeout = TimeSpan.FromMilliseconds( 30 );

	public async Task<IpRange> GetAsync( CancellationToken cancellationToken )
	{
		var text = await LookupUrl.GetStringAsync( cancellationToken: cancellationToken );
		if( !IPAddress.TryParse( text.Trim(), out var address ) || address.AddressFamily != AddressFamily.InterNetwork )
			throw new InvalidDataException( $"{LookupUrl} returned '{Truncate( text )}', not an IPv4 address" );

		Log.Debug( "Public IP address {Address}", address );

		if( !await IsCgnatAsync( address, cancellationToken ) )
			return new IpRange( address.ToString(), address.ToString() );

		// It's safe to allow the whole block: CGNAT prevents any inbound connection to it
		var network = IPNetwork2.Parse( $"{address}/{settings.SubnetLength}" );
		var range = new IpRange( network.FirstUsable.ToString(), network.LastUsable.ToString() );
		Log.Debug( "CGNAT detected: allowing {Range}", range );
		return range;
	}

	/// <summary>
	/// A home router owns the public address, so a ping with a short TTL reaches it. Behind CGNAT the address is on
	/// the carrier's equipment, further away, and the ping's TTL runs out first.
	/// </summary>
	private async Task<bool> IsCgnatAsync( IPAddress address, CancellationToken cancellationToken )
	{
		try
		{
			using var ping = new Ping();
			// The default payload: without raw-socket rights, .NET on Linux pings through the system's ping command,
			// which can't send a custom one
			var reply = await ping.SendPingAsync( address, PingTimeout, buffer: null, new PingOptions { Ttl = settings.TTL }, cancellationToken );
			return reply.Status != IPStatus.Success;
		}
		catch( Exception ex ) when( ex is PingException or PlatformNotSupportedException or InvalidOperationException )
		{
			// Can't tell (no permission to ping, say): allow the single address, the narrower choice
			Log.Debug( "CGNAT check failed, assuming no CGNAT: {Error}", ex.GetBaseException().Message );
			return false;
		}
	}

	private static string Truncate( string text )
		=> text.Length <= 40 ? text : text[..40] + "…";
}
