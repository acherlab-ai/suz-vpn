using System.Text;
using System.Text.Json;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Networking;

namespace SuzVpn.Client.Services;

public sealed class RouteRecord
{
    public string DestinationIp { get; set; } = string.Empty;
    public string NextHop { get; set; } = string.Empty;
    public int InterfaceIndex { get; set; }
    public int RouteMetric { get; set; } = 1;
}

public sealed class FirewallProfileBackup
{
    public string Name { get; set; } = string.Empty;
    public string Enabled { get; set; } = "True";
    public string DefaultInboundAction { get; set; } = "Block";
    public string DefaultOutboundAction { get; set; } = "Allow";
}

/// <summary>
/// Write-ahead record of local network changes (bypass routes and kill switch) so a crash or
/// forced exit can be rolled back on the next launch. Contains no keys or tokens.
/// </summary>
public sealed class RuntimeState
{
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public string TunnelName { get; set; } = SuzVpnConstants.TunnelName;
    public List<RouteRecord> BypassRoutes { get; set; } = new();
    public List<string> ProtectedIps { get; set; } = new();
    public List<string> EndpointIps { get; set; } = new();
    public bool KillSwitchApplied { get; set; }
    public List<FirewallProfileBackup> FirewallProfiles { get; set; } = new();
    public string? TunnelAlias { get; set; }
    public string? ClientAddressCidr { get; set; }
    public List<string> DnsServers { get; set; } = new();

    public bool IsEmpty => BypassRoutes.Count == 0 && !KillSwitchApplied;
}

public sealed class RuntimeStateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private readonly string _directory;
    private readonly IClientLogger _logger;

    public RuntimeStateStore(string backupDirectory, IClientLogger logger)
    {
        _directory = backupDirectory;
        _logger = logger;
        StatePath = Path.Combine(backupDirectory, "vpn-state.json");
    }

    public string StatePath { get; }

    public RuntimeState? Load()
    {
        try
        {
            if (!File.Exists(StatePath))
            {
                return null;
            }

            var json = File.ReadAllText(StatePath, Encoding.UTF8);
            var state = JsonSerializer.Deserialize<RuntimeState>(json, JsonOptions);
            return state;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            _logger.Warn($"Không đọc được tệp trạng thái mạng tạm thời: {ex.GetType().Name}.");
            return null;
        }
    }

    public void Save(RuntimeState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        state.UpdatedAt = DateTimeOffset.UtcNow;
        Directory.CreateDirectory(_directory);
        var json = JsonSerializer.Serialize(state, JsonOptions);
        var temp = StatePath + ".tmp";
        File.WriteAllText(temp, json, new UTF8Encoding(false));
        File.Move(temp, StatePath, overwrite: true);
    }

    public void Clear()
    {
        try
        {
            if (File.Exists(StatePath))
            {
                File.Delete(StatePath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Warn($"Không xóa được tệp trạng thái mạng tạm thời: {ex.GetType().Name}.");
        }
    }

    public static RouteRecord ToRecord(BypassRoute route) => new()
    {
        DestinationIp = route.DestinationIp,
        NextHop = route.NextHop,
        InterfaceIndex = route.InterfaceIndex,
        RouteMetric = route.RouteMetric
    };

    public static BypassRoute ToBypass(RouteRecord record) => new(
        record.DestinationIp,
        string.IsNullOrWhiteSpace(record.NextHop) ? "0.0.0.0" : record.NextHop,
        record.InterfaceIndex,
        record.RouteMetric <= 0 ? 1 : record.RouteMetric,
        AlreadyExisted: false);
}
