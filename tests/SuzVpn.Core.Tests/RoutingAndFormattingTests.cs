using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Models;
using SuzVpn.Core.Networking;
using Xunit;

namespace SuzVpn.Core.Tests;

public class RoutingPlannerTests
{
    private static RouteSnapshot Snapshot() => new(new[]
    {
        new RouteEntry("0.0.0.0/0", "10.0.0.1", 13, 0, 0),
        new RouteEntry("0.0.0.0/0", "10.0.0.1", 8, 0, 25),
        new RouteEntry("10.0.0.0/24", "0.0.0.0", 13, 0, 0),
        new RouteEntry("10.10.0.0/16", "10.0.0.254", 13, 0, 0),
        new RouteEntry("10.10.5.7/32", "10.0.0.253", 8, 0, 25),
        new RouteEntry("192.168.50.0/24", "10.0.0.254", 13, 0, 0)
    }, DateTimeOffset.UtcNow);

    [Fact]
    public void FindBestRoute_UsesLongestPrefixThenMetric()
    {
        var route = RoutingPlanner.FindBestRoute(Snapshot().Routes, IPAddress.Parse("10.10.5.7"));
        Assert.NotNull(route);
        Assert.Equal("10.10.5.7/32", route!.DestinationPrefix);

        route = RoutingPlanner.FindBestRoute(Snapshot().Routes, IPAddress.Parse("10.10.5.8"));
        Assert.Equal("10.10.0.0/16", route!.DestinationPrefix);

        route = RoutingPlanner.FindBestRoute(Snapshot().Routes, IPAddress.Parse("8.8.8.8"));
        Assert.Equal("0.0.0.0/0", route!.DestinationPrefix);
        Assert.Equal(13, route.InterfaceIndex);
    }

    [Fact]
    public void PlanBypasses_PinsHostRouteForRdpPeer_AndSkipsExistingHostRoute()
    {
        var plan = RoutingPlanner.PlanBypasses(Snapshot(), new[] { "10.10.5.9", "10.10.5.7", "10.0.0.146", "192.168.50.10", "127.0.0.1", "203.0.113.9", "10.10.5.9" });

        // 10.10.5.7 already has a host route; 127.0.0.1 is non-routable; 203.0.113.9 has no route.
        Assert.Single(plan.AlreadyPresent);
        Assert.Equal("10.10.5.7", plan.AlreadyPresent[0].DestinationIp);
        Assert.Equal(new[] { "127.0.0.1" }, plan.IgnoredIps);
        Assert.Empty(plan.UnroutableIps);

        var rdpBypass = plan.RoutesToAdd.Single(r => r.DestinationIp == "10.10.5.9");
        Assert.Equal("10.0.0.254", rdpBypass.NextHop);
        Assert.Equal(13, rdpBypass.InterfaceIndex);
        Assert.Equal(1, rdpBypass.RouteMetric);

        var localBypass = plan.RoutesToAdd.Single(r => r.DestinationIp == "10.0.0.146");
        Assert.Equal("0.0.0.0", localBypass.NextHop);
        Assert.Equal(13, localBypass.InterfaceIndex);
        Assert.Equal(4, plan.RoutesToAdd.Count); // 10.10.5.9, 10.0.0.146, 192.168.50.10 (no dupes)
    }

    [Fact]
    public void FindRdpPeerAddresses_ReturnsEstablishedPeersOnly()
    {
        var connections = new[]
        {
            new TcpConnectionInfo("10.0.0.146", 3389, "198.51.100.24", 51234, "Established"),
            new TcpConnectionInfo("10.0.0.146", 3389, "198.51.100.25", 51235, "TimeWait"),
            new TcpConnectionInfo("10.0.0.146", 55000, "203.0.113.10", 3389, "Established"),
            new TcpConnectionInfo("10.0.0.146", 55001, "198.51.100.24", 3389, "Established"),
            new TcpConnectionInfo("10.0.0.146", 55002, "127.0.0.1", 3389, "Established"),
            new TcpConnectionInfo("10.0.0.146", 55003, "::1", 3389, "Established"),
            new TcpConnectionInfo("10.0.0.146", 8080, "198.51.100.99", 443, "Established")
        };

        var peers = RoutingPlanner.FindRdpPeerAddresses(connections);
        Assert.Equal(new[] { "198.51.100.24", "203.0.113.10" }, peers);
    }

    [Fact]
    public void FindDefaultRoutes_SortedByTotalMetric()
    {
        var defaults = RoutingPlanner.FindDefaultRoutes(Snapshot());
        Assert.Equal(2, defaults.Count);
        Assert.Equal(13, defaults[0].InterfaceIndex);
        Assert.Equal(8, defaults[1].InterfaceIndex);
    }
}

public class ThroughputFormatterTests
{
    [Theory]
    [InlineData(0, "0 B/s")]
    [InlineData(512, "512 B/s")]
    [InlineData(1536, "1.5 KB/s")]
    [InlineData(2.5 * 1024 * 1024, "2.50 MB/s")]
    public void FormatRate_FormatsRealByteRates(double rate, string expected)
    {
        Assert.Equal(expected, ThroughputFormatter.FormatRate(rate));
    }

    [Fact]
    public void FormatDuration_AndLatency()
    {
        Assert.Equal("05:59:59", ThroughputFormatter.FormatDuration(TimeSpan.FromSeconds(21599)));
        Assert.Equal("00:00:00", ThroughputFormatter.FormatDuration(TimeSpan.FromSeconds(-5)));
        Assert.Equal("—", ThroughputFormatter.FormatLatency(null));
        Assert.Equal("23 ms", ThroughputFormatter.FormatLatency(23));
    }
}

public class SecretRedactorExtraTests
{
    [Fact]
    public void ApiKeyPrefixedSecrets_AreScrubbed_ButSessionIdsRemainReadable()
    {
        var apiKey = "suzk_" + new string('a', 32);
        var sessionId = "suz_2612261200_abcdef12";
        var text = SecretRedactor.Scrub($"key={apiKey} session={sessionId}");
        Assert.DoesNotContain(apiKey, text);
        Assert.Contains(sessionId, text);
    }
}
