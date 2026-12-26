using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace SuzVpn.Core.Networking;

public sealed record RouteEntry(string DestinationPrefix, string NextHop, int InterfaceIndex, int RouteMetric, int InterfaceMetric)
{
    public int TotalMetric => RouteMetric + InterfaceMetric;
}

public sealed record RouteSnapshot(IReadOnlyList<RouteEntry> Routes, DateTimeOffset TakenAt)
{
    public static RouteSnapshot Empty => new(Array.Empty<RouteEntry>(), DateTimeOffset.UtcNow);
}

public sealed record BypassRoute(string DestinationIp, string NextHop, int InterfaceIndex, int RouteMetric, bool AlreadyExisted);

public sealed record BypassPlan(
    IReadOnlyList<BypassRoute> RoutesToAdd,
    IReadOnlyList<BypassRoute> AlreadyPresent,
    IReadOnlyList<string> UnroutableIps,
    IReadOnlyList<string> IgnoredIps);

public sealed record TcpConnectionInfo(string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State);

/// <summary>Pure route planning logic so it can be unit tested without touching a live routing table.</summary>
public static class RoutingPlanner
{
    public static RouteEntry? FindBestRoute(IEnumerable<RouteEntry> routes, IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        var target = ToUInt32(address);
        RouteEntry? best = null;
        var bestPrefix = -1;

        foreach (var route in routes)
        {
            if (!TryParseIpv4Cidr(route.DestinationPrefix, out var network, out var prefixLength))
            {
                continue;
            }

            if (!Contains(network, prefixLength, target))
            {
                continue;
            }

            if (prefixLength > bestPrefix ||
                (prefixLength == bestPrefix && best is not null && route.TotalMetric < best.TotalMetric))
            {
                best = route;
                bestPrefix = prefixLength;
            }
        }

        return best;
    }

    public static RouteEntry? FindDefaultRoute(RouteSnapshot snapshot)
    {
        return FindDefaultRoutes(snapshot).FirstOrDefault();
    }

    public static IReadOnlyList<RouteEntry> FindDefaultRoutes(RouteSnapshot snapshot)
    {
        return snapshot.Routes
            .Where(r => string.Equals(r.DestinationPrefix, "0.0.0.0/0", StringComparison.Ordinal))
            .Where(r => r.InterfaceIndex > 0 && !string.IsNullOrWhiteSpace(r.NextHop))
            .OrderBy(r => r.TotalMetric)
            .ThenBy(r => r.RouteMetric)
            .ToArray();
    }

    /// <summary>
    /// For every protected IPv4 address, pins a /32 route using the same interface and next hop that
    /// served the address before the VPN existed. Existing /32 routes are left untouched.
    /// </summary>
    public static BypassPlan PlanBypasses(RouteSnapshot snapshot, IEnumerable<string> protectedIps)
    {
        var toAdd = new List<BypassRoute>();
        var existing = new List<BypassRoute>();
        var unroutable = new List<string>();
        var ignored = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var raw in protectedIps)
        {
            if (string.IsNullOrWhiteSpace(raw) || !IPAddress.TryParse(raw.Trim(), out var ip))
            {
                ignored.Add(raw ?? string.Empty);
                continue;
            }

            if (ip.AddressFamily != AddressFamily.InterNetwork || IsNonRoutable(ip))
            {
                ignored.Add(ip.ToString());
                continue;
            }

            var text = ip.ToString();
            if (!seen.Add(text))
            {
                continue;
            }

            var route = FindBestRoute(snapshot.Routes, ip);
            if (route is null || route.InterfaceIndex <= 0)
            {
                unroutable.Add(text);
                continue;
            }

            var nextHop = string.IsNullOrWhiteSpace(route.NextHop) ? "0.0.0.0" : route.NextHop;
            if (string.Equals(route.DestinationPrefix, text + "/32", StringComparison.Ordinal))
            {
                existing.Add(new BypassRoute(text, nextHop, route.InterfaceIndex, route.RouteMetric, true));
            }
            else
            {
                toAdd.Add(new BypassRoute(text, nextHop, route.InterfaceIndex, 1, false));
            }
        }

        return new BypassPlan(toAdd, existing, unroutable, ignored);
    }

    public static IReadOnlyList<string> FindRdpPeerAddresses(IEnumerable<TcpConnectionInfo> connections)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var connection in connections)
        {
            if (!string.Equals(connection.State, "Established", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (connection.LocalPort != 3389 && connection.RemotePort != 3389)
            {
                continue;
            }

            if (!IPAddress.TryParse(connection.RemoteAddress, out var remote) ||
                remote.AddressFamily != AddressFamily.InterNetwork ||
                IsNonRoutable(remote))
            {
                continue;
            }

            if (seen.Add(remote.ToString()))
            {
                result.Add(remote.ToString());
            }
        }

        return result;
    }

    public static bool TryParseIpv4Cidr(string? cidr, out uint network, out int prefixLength)
    {
        network = 0;
        prefixLength = 0;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var parts = cidr.Trim().Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength) || prefixLength is < 0 or > 32)
        {
            return false;
        }

        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        network = ToUInt32(ip) & mask;
        return true;
    }

    private static bool Contains(uint network, int prefixLength, uint address)
    {
        if (prefixLength == 0)
        {
            return true;
        }

        var mask = uint.MaxValue << (32 - prefixLength);
        return (address & mask) == network;
    }

    private static bool IsNonRoutable(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (bytes.Length != 4)
        {
            return true;
        }

        return bytes[0] == 0 ||
               bytes[0] == 127 ||
               bytes[0] >= 224 ||
               (bytes[0] == 169 && bytes[1] == 254);
    }

    private static uint ToUInt32(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }
}
