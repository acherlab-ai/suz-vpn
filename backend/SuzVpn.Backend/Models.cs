using SuzVpn.Core;
using SuzVpn.Core.Crypto;

namespace SuzVpn.Backend;

public static class KeyMaterial
{
    public static string GeneratePresharedKeyBase64() => Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    public static bool IsValidWireGuardKey(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64) || base64.Length != 44)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromBase64String(base64);
            return bytes.Length == 32 && string.Equals(Convert.ToBase64String(bytes), base64, StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string NewSessionId(DateTimeOffset now)
    {
        Span<byte> random = stackalloc byte[4];
        System.Security.Cryptography.RandomNumberGenerator.Fill(random);
        return $"suz_{now.UtcDateTime:yyMMddHHmm}_{Convert.ToHexString(random).ToLowerInvariant()}";
    }
}

public sealed class SessionRecord
{
    public string Id { get; set; } = string.Empty;
    public string RequestId { get; set; } = string.Empty;
    public string Status { get; set; } = "active";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int TtlSeconds { get; set; }
    public string? Label { get; set; }
    public string ClientPublicKey { get; set; } = string.Empty;
    public string ClientAddress { get; set; } = string.Empty;
    public string ExitIp { get; set; } = string.Empty;
    public string PresharedKey { get; set; } = string.Empty;
    public bool PeerInstalled { get; set; }
}

public sealed class SessionSummaryDto
{
    public string Id { get; set; } = string.Empty;
    public string RequestId { get; set; } = string.Empty;
    public string Status { get; set; } = "active";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int TtlSeconds { get; set; }
    public string? Label { get; set; }
    public string? ExitIp { get; set; }
    public string? ClientPublicKey { get; set; }
}

public sealed class WireGuardConnectionDto
{
    public string Protocol { get; set; } = "wireguard";
    public string Endpoint { get; set; } = string.Empty;
    public string ServerPublicKey { get; set; } = string.Empty;
    public string ClientAddress { get; set; } = string.Empty;
    public List<string> AllowedIps { get; set; } = new() { "0.0.0.0/1", "128.0.0.0/1" };
    public List<string> Dns { get; set; } = new();
    public string PresharedKey { get; set; } = string.Empty;
    public int Mtu { get; set; } = 1420;
    public int PersistentKeepalive { get; set; } = 25;
}

public sealed class SessionEnvelopeDto
{
    public SessionSummaryDto Session { get; set; } = new();
    public WireGuardConnectionDto? Connection { get; set; }
    public DateTimeOffset ServerTime { get; set; }
}

public sealed class CreateSessionRequestDto
{
    public string? RequestId { get; set; }
    public string? ClientPublicKey { get; set; }
    public int? TtlSeconds { get; set; }
    public string? ExcludeExitIp { get; set; }
    public string? Label { get; set; }

    /// <summary>Optional one-time X25519 public key. When set, the session envelope is returned sealed to it.</summary>
    public string? SealPublicKey { get; set; }
}

public sealed class SealedSessionResponseDto
{
    public SessionSummaryDto Session { get; set; } = new();
    public SealedEnvelope? Sealed { get; set; }
    public DateTimeOffset ServerTime { get; set; }
}

public sealed class BackendStatusDto
{
    public string Status { get; set; } = "ok";
    public string Version { get; set; } = SuzVpnConstants.Version;
    public int ActiveSessions { get; set; }
    public int MaxSessions { get; set; }
    public int ExitIpCount { get; set; }
    public DateTimeOffset ServerTime { get; set; }
}

public sealed class ApiErrorEnvelope
{
    public ApiErrorBody Error { get; set; } = new();
}

public sealed class ApiErrorBody
{
    public string Code { get; set; } = "error";
    public string Message { get; set; } = string.Empty;
}

public sealed class ApiException : Exception
{
    public ApiException(int statusCode, string code, string message) : base(message)
    {
        StatusCode = statusCode;
        Code = code;
    }

    public int StatusCode { get; }
    public string Code { get; }
}
