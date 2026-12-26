using System.Net;
using SuzVpn.Core.Crypto;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.WireGuard;

public static class WireGuardConfigBuilder
{
    /// <summary>
    /// Builds a single-peer WireGuard client configuration.
    ///
    /// The two /1 routes cover all IPv4 without using the literal 0.0.0.0/0 or ::/0 prefix.
    /// This is deliberate: WireGuard for Windows silently enables its built-in WFP firewall when a
    /// single peer contains a /0 route, and that firewall blocks RDP on the physical NIC.
    /// SUZ VPN implements its own RDP-aware kill switch instead.
    /// </summary>
    public static string Build(string privateKeyBase64, WireGuardConnectionInfo connection)
    {
        Validate(privateKeyBase64, connection);

        var lines = new List<string>
        {
            "[Interface]",
            $"PrivateKey = {privateKeyBase64}",
            $"Address = {connection.ClientAddress}",
            $"DNS = {string.Join(", ", connection.Dns)}",
            $"MTU = {connection.Mtu}",
            string.Empty,
            "[Peer]",
            $"PublicKey = {connection.ServerPublicKey}",
            $"PresharedKey = {connection.PresharedKey}",
            $"Endpoint = {connection.Endpoint}",
            $"AllowedIPs = {string.Join(", ", connection.AllowedIps)}",
            $"PersistentKeepalive = {connection.PersistentKeepalive}"
        };

        return string.Join("\n", lines) + "\n";
    }

    public static void Validate(string privateKeyBase64, WireGuardConnectionInfo connection)
    {
        if (!WireGuardKeys.TryDecodeKey(privateKeyBase64, out _))
        {
            throw new ArgumentException("Private key WireGuard không hợp lệ.");
        }

        ArgumentNullException.ThrowIfNull(connection);

        if (!string.Equals(connection.Protocol, SuzVpnConstants.Protocol, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Giao thức không được hỗ trợ (chỉ hỗ trợ WireGuard).");
        }

        if (!WireGuardKeys.TryDecodeKey(connection.ServerPublicKey, out _))
        {
            throw new ArgumentException("Public key của máy chủ không hợp lệ.");
        }

        if (!WireGuardKeys.TryDecodeKey(connection.PresharedKey, out _))
        {
            throw new ArgumentException("Preshared key của phiên không hợp lệ.");
        }

        EnsureNoControlCharacters(connection.Endpoint, nameof(connection.Endpoint));
        if (!TryParseEndpoint(connection.Endpoint, out _, out var port) || port is < 1 or > 65535)
        {
            throw new ArgumentException("Endpoint VPN không hợp lệ.");
        }

        if (!TryParseCidr(connection.ClientAddress, out var clientIp) || clientIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException("Địa chỉ tunnel của client không hợp lệ.");
        }

        if (!IsSafeV4TunnelAddress(clientIp))
        {
            throw new ArgumentException("Địa chỉ tunnel của client nằm ngoài dải cho phép.");
        }

        if (connection.AllowedIps is null || connection.AllowedIps.Count == 0)
        {
            throw new ArgumentException("AllowedIPs rỗng.");
        }

        // Never allow a literal /0 from the wire: it would trigger WireGuard's built-in firewall.
        foreach (var cidr in connection.AllowedIps)
        {
            EnsureNoControlCharacters(cidr, nameof(connection.AllowedIps));
            if (!TryParseCidr(cidr, out var network) || network.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                throw new ArgumentException("AllowedIPs chỉ hỗ trợ IPv4 CIDR.");
            }

            var prefix = int.Parse(cidr.Split('/')[1], System.Globalization.CultureInfo.InvariantCulture);
            if (prefix == 0)
            {
                throw new ArgumentException("AllowedIPs không được chứa tiền tố /0.");
            }
        }

        if (connection.Dns is null || connection.Dns.Count == 0)
        {
            throw new ArgumentException("DNS rỗng.");
        }

        foreach (var dns in connection.Dns)
        {
            if (!IPAddress.TryParse(dns, out var dnsIp) || dnsIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                throw new ArgumentException("DNS phải là địa chỉ IPv4.");
            }
        }

        if (connection.Mtu is < 1280 or > 1500)
        {
            throw new ArgumentException("MTU ngoài khoảng hợp lệ.");
        }

        if (connection.PersistentKeepalive is < 0 or > 65535)
        {
            throw new ArgumentException("PersistentKeepalive không hợp lệ.");
        }
    }

    public static bool TryParseEndpoint(string? endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        // Accept host:port and [ipv6]:port. Hostnames are resolved later by WireGuard.
        var text = endpoint.Trim();
        string hostPart;
        string portPart;
        if (text.StartsWith('['))
        {
            var end = text.IndexOf(']');
            if (end < 0 || end + 2 > text.Length || text[end + 1] != ':')
            {
                return false;
            }

            hostPart = text[1..end];
            portPart = text[(end + 2)..];
            if (!IPAddress.TryParse(hostPart, out var v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return false;
            }
        }
        else
        {
            var idx = text.LastIndexOf(':');
            if (idx <= 0 || idx == text.Length - 1 || text.IndexOf(':') != idx)
            {
                return false;
            }

            hostPart = text[..idx];
            portPart = text[(idx + 1)..];
            if (hostPart.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-')))
            {
                return false;
            }
        }

        if (!int.TryParse(portPart, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) || port is < 1 or > 65535)
        {
            return false;
        }

        host = hostPart;
        return hostPart.Length > 0;
    }

    private static bool TryParseCidr(string? cidr, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip))
        {
            return false;
        }

        if (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var prefix))
        {
            return false;
        }

        var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > max)
        {
            return false;
        }

        address = ip;
        return true;
    }

    private static bool IsSafeV4TunnelAddress(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (bytes.Length != 4)
        {
            return false;
        }

        // RFC 1918 ranges commonly used for tunnels.
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168);
    }

    private static void EnsureNoControlCharacters(string? value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(c => c is '\r' or '\n' or '\0' || char.IsControl(c)))
        {
            throw new ArgumentException($"{name} chứa ký tự không hợp lệ.");
        }
    }
}
