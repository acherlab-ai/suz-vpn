using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace SuzVpn.Backend;

public sealed class BackendOptions
{
    public const int HardMaxTtlSeconds = 21_600;
    public const int MinTtlSeconds = 60;
    public const int DefaultMaxActiveSessions = 32;

    private static readonly Regex InterfaceNameRegex = new("^[a-zA-Z0-9_.-]{1,15}$", RegexOptions.Compiled);

    public string ApiToken { get; init; } = string.Empty;
    public string Endpoint { get; init; } = string.Empty;
    public string ListenUrl { get; init; } = "http://127.0.0.1:8787";
    public IReadOnlyList<string> ExitIps { get; init; } = Array.Empty<string>();
    public string DataDir { get; init; } = "/var/lib/suz-vpn";
    public string WgInterface { get; init; } = "wg0";
    public string WanInterface { get; init; } = "eth0";
    public string TunnelSubnet { get; init; } = "10.66.0.0/24";
    public uint TunnelNetwork { get; init; }
    public int TunnelPrefixLength { get; init; } = 24;
    public uint TunnelServerIp { get; init; }
    public uint TunnelFirstClientIp { get; init; }
    public uint TunnelLastClientIp { get; init; }
    public IReadOnlyList<string> Dns { get; init; } = new[] { "1.1.1.1", "1.0.0.1" };
    public string WgDriver { get; init; } = "linux";
    public int MaxTtlSeconds { get; init; } = HardMaxTtlSeconds;
    public int MaxActiveSessions { get; init; } = DefaultMaxActiveSessions;
    public int SweepIntervalSeconds { get; init; } = 5;

    public static BackendOptions FromConfiguration(IConfiguration configuration, IHostEnvironment environment)
    {
        var token = (configuration["SUZ_API_TOKEN"] ?? string.Empty).Trim();
        var endpoint = (configuration["SUZ_ENDPOINT"] ?? string.Empty).Trim();
        var listenUrl = string.IsNullOrWhiteSpace(configuration["SUZ_LISTEN_URL"]) ? "http://127.0.0.1:8787" : configuration["SUZ_LISTEN_URL"]!.Trim();
        var exitIps = SplitList(configuration["SUZ_EXIT_IPS"]);
        var dataDir = string.IsNullOrWhiteSpace(configuration["SUZ_DATA_DIR"]) ? "/var/lib/suz-vpn" : configuration["SUZ_DATA_DIR"]!.Trim();
        var wgInterface = string.IsNullOrWhiteSpace(configuration["SUZ_WG_INTERFACE"]) ? "wg0" : configuration["SUZ_WG_INTERFACE"]!.Trim();
        var wanInterface = string.IsNullOrWhiteSpace(configuration["SUZ_WAN_INTERFACE"]) ? "eth0" : configuration["SUZ_WAN_INTERFACE"]!.Trim();
        var tunnelSubnet = string.IsNullOrWhiteSpace(configuration["SUZ_TUNNEL_SUBNET"]) ? "10.66.0.0/24" : configuration["SUZ_TUNNEL_SUBNET"]!.Trim();
        var dns = SplitList(configuration["SUZ_DNS"]);
        if (dns.Count == 0)
        {
            dns = new List<string> { "1.1.1.1", "1.0.0.1" };
        }

        var driver = string.IsNullOrWhiteSpace(configuration["SUZ_WG_DRIVER"]) ? "linux" : configuration["SUZ_WG_DRIVER"]!.Trim().ToLowerInvariant();
        var maxTtl = ParseInt(configuration["SUZ_MAX_TTL_SECONDS"], HardMaxTtlSeconds);
        var maxActive = ParseInt(configuration["SUZ_MAX_ACTIVE_SESSIONS"], DefaultMaxActiveSessions);
        var sweepSeconds = ParseInt(configuration["SUZ_SWEEP_INTERVAL_SECONDS"], 5);

        if (!TryParseNetwork(tunnelSubnet, out var network, out var prefix, out var first, out var last, out var serverIp))
        {
            throw new InvalidOperationException("SUZ_TUNNEL_SUBNET must be an IPv4 CIDR between /16 and /29 (for example 10.66.0.0/24).");
        }

        var options = new BackendOptions
        {
            ApiToken = token,
            Endpoint = endpoint,
            ListenUrl = listenUrl,
            ExitIps = exitIps,
            DataDir = dataDir,
            WgInterface = wgInterface,
            WanInterface = wanInterface,
            TunnelSubnet = tunnelSubnet,
            TunnelNetwork = network,
            TunnelPrefixLength = prefix,
            TunnelServerIp = serverIp,
            TunnelFirstClientIp = first,
            TunnelLastClientIp = last,
            Dns = dns,
            WgDriver = driver,
            MaxTtlSeconds = Math.Clamp(maxTtl, MinTtlSeconds, HardMaxTtlSeconds),
            MaxActiveSessions = Math.Clamp(maxActive, 1, 250),
            SweepIntervalSeconds = Math.Clamp(sweepSeconds, 1, 60)
        };

        options.Validate(environment);
        return options;
    }

    public void Validate(IHostEnvironment environment)
    {
        var errors = new List<string>();
        if (ApiToken.Length < 24 || ApiToken.StartsWith("replace-with", StringComparison.OrdinalIgnoreCase))
        {
            errors.Add("SUZ_API_TOKEN must be set to a random value of at least 24 characters.");
        }

        if (!IsValidEndpoint(Endpoint))
        {
            errors.Add("SUZ_ENDPOINT must be host:port (for example vpn.example.com:51820).");
        }

        if (!Uri.TryCreate(ListenUrl, UriKind.Absolute, out var listenUri) || (listenUri.Scheme != "http" && listenUri.Scheme != "https"))
        {
            errors.Add("SUZ_LISTEN_URL must be a valid http(s) URL (default http://127.0.0.1:8787).");
        }

        if (ExitIps.Count == 0)
        {
            errors.Add("SUZ_EXIT_IPS must contain at least one public IPv4 egress address. Configure two or more to support IP rotation.");
        }

        var seenExit = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in ExitIps)
        {
            if (!IPAddress.TryParse(raw, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || !seenExit.Add(ip.ToString()))
            {
                errors.Add($"SUZ_EXIT_IPS contains an invalid or duplicate IPv4 address: '{raw}'.");
            }
        }

        if (!InterfaceNameRegex.IsMatch(WgInterface) || WgInterface == "lo")
        {
            errors.Add("SUZ_WG_INTERFACE is not a valid WireGuard interface name.");
        }

        if (!InterfaceNameRegex.IsMatch(WanInterface) || WanInterface == "lo")
        {
            errors.Add("SUZ_WAN_INTERFACE is not a valid WAN interface name.");
        }

        if (Dns.Count == 0 || Dns.Any(x => !IPAddress.TryParse(x, out var dnsIp) || dnsIp.AddressFamily != AddressFamily.InterNetwork))
        {
            errors.Add("SUZ_DNS must be a comma-separated list of IPv4 DNS servers.");
        }

        if (WgDriver is not ("linux" or "memory"))
        {
            errors.Add("SUZ_WG_DRIVER must be 'linux' (production) or 'memory' (tests only).");
        }

        if (WgDriver == "memory" && !environment.IsEnvironment("Testing") && !string.Equals(Environment.GetEnvironmentVariable("SUZ_ALLOW_TEST_DRIVER"), "1", StringComparison.Ordinal))
        {
            errors.Add("The memory WireGuard driver is allowed only in the Testing environment (or with SUZ_ALLOW_TEST_DRIVER=1 for local integration tests). Never use it in production.");
        }

        if (WgDriver == "linux" && !OperatingSystem.IsLinux())
        {
            errors.Add("The linux WireGuard driver can run only on Linux. Use the VPS deployment for production.");
        }

        if (MaxTtlSeconds < MinTtlSeconds || MaxTtlSeconds > HardMaxTtlSeconds)
        {
            errors.Add($"SUZ_MAX_TTL_SECONDS must be between {MinTtlSeconds} and {HardMaxTtlSeconds}.");
        }

        if (errors.Count > 0)
        {
            throw new InvalidOperationException("Invalid SUZ VPN backend configuration: " + string.Join(" ", errors));
        }
    }

    public static bool IsValidEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            return false;
        }

        var idx = endpoint.LastIndexOf(':');
        if (idx <= 0 || idx == endpoint.Length - 1)
        {
            return false;
        }

        var host = endpoint[..idx];
        var portText = endpoint[(idx + 1)..];
        if (host.StartsWith('[') && host.EndsWith(']'))
        {
            host = host[1..^1];
            if (!IPAddress.TryParse(host, out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
        }
        else if (host.Contains(':'))
        {
            return false;
        }
        else if (host.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-')))
        {
            return false;
        }

        return host.Length > 0 && int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535;
    }

    private static List<string> SplitList(string? value)
    {
        return (value ?? string.Empty)
            .Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim())
            .Where(x => x.Length > 0)
            .ToList();
    }

    private static int ParseInt(string? value, int fallback)
    {
        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : fallback;
    }

    private static bool TryParseNetwork(string cidr, out uint network, out int prefix, out uint first, out uint last, out uint serverIp)
    {
        network = 0;
        prefix = 0;
        first = 0;
        last = 0;
        serverIp = 0;
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix is < 16 or > 29)
        {
            return false;
        }

        var bytes = ip.GetAddressBytes();
        var raw = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        var mask = uint.MaxValue << (32 - prefix);
        network = raw & mask;
        var broadcast = network | ~mask;
        if (broadcast - network < 3)
        {
            return false;
        }

        serverIp = network + 1;
        first = network + 2;
        last = broadcast - 1;
        return true;
    }
}
