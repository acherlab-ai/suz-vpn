using System.Text.Json.Serialization;

namespace SuzVpn.Core.Models;

public static class SessionStatuses
{
    public const string Active = "active";
    public const string Expired = "expired";
    public const string Revoked = "revoked";
    public const string Failed = "failed";
}

public sealed class SessionInfo
{
    public string Id { get; set; } = string.Empty;
    public string RequestId { get; set; } = string.Empty;
    public string Status { get; set; } = SessionStatuses.Active;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int TtlSeconds { get; set; }
    public string? Label { get; set; }
    public string? ExitIp { get; set; }
    public string? ClientPublicKey { get; set; }

    [JsonIgnore]
    public bool IsActive => string.Equals(Status, SessionStatuses.Active, StringComparison.OrdinalIgnoreCase);
}

public sealed class WireGuardConnectionInfo
{
    public string Protocol { get; set; } = SuzVpnConstants.Protocol;
    public string Endpoint { get; set; } = string.Empty;
    public string ServerPublicKey { get; set; } = string.Empty;
    public string ClientAddress { get; set; } = string.Empty;
    public List<string> AllowedIps { get; set; } = new();
    public List<string> Dns { get; set; } = new();
    public string PresharedKey { get; set; } = string.Empty;
    public int Mtu { get; set; } = 1420;
    public int PersistentKeepalive { get; set; } = 25;
}

public sealed class SessionEnvelope
{
    public SessionInfo Session { get; set; } = new();
    public WireGuardConnectionInfo? Connection { get; set; }
    public DateTimeOffset ServerTime { get; set; }
}

public sealed class CreateSessionRequest
{
    public string RequestId { get; set; } = string.Empty;
    public string ClientPublicKey { get; set; } = string.Empty;
    public int? TtlSeconds { get; set; }
    public string? ExcludeExitIp { get; set; }
    public string? Label { get; set; }
}

public sealed class BackendStatus
{
    public string Status { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public int ActiveSessions { get; set; }
    public int MaxSessions { get; set; }
    public int ExitIpCount { get; set; }
    public DateTimeOffset ServerTime { get; set; }
}

/// <summary>
/// An in-memory WireGuard identity. PrivateKey/PublicKey never leave the client except for the public key.
/// </summary>
public sealed class WireGuardKeyPair
{
    public string PrivateKey { get; init; } = string.Empty;
    public string PublicKey { get; init; } = string.Empty;
}

public sealed class ClientSessionContext
{
    public SessionEnvelope Envelope { get; init; } = new();
    public WireGuardKeyPair Keys { get; init; } = new();
    public string RequestId { get; init; } = string.Empty;
    public TimeSpan ServerClockOffset { get; set; }
    public string JobStatus { get; set; } = "Completed";

    public DateTimeOffset ServerNow => DateTimeOffset.UtcNow + ServerClockOffset;
    public TimeSpan Remaining => Envelope.Session.ExpiresAt - ServerNow;
}
