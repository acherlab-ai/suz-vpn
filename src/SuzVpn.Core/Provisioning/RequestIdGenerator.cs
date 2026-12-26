using System.Security.Cryptography;
using System.Text;

namespace SuzVpn.Core.Provisioning;

public static class RequestIdGenerator
{
    public static string NewRequestId()
    {
        Span<byte> random = stackalloc byte[8];
        RandomNumberGenerator.Fill(random);
        return $"req_{DateTimeOffset.UtcNow:yyyyMMddHHmmss}_{Convert.ToHexString(random).ToLowerInvariant()}";
    }

    public static string NewTunnelNameSuffix()
    {
        Span<byte> random = stackalloc byte[3];
        RandomNumberGenerator.Fill(random);
        return Convert.ToHexString(random).ToLowerInvariant();
    }

    public static string Sha256Hex(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    }
}
