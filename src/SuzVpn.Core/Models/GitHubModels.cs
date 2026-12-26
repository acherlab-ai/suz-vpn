using System.Text.Json.Serialization;

namespace SuzVpn.Core.Models;

public sealed class GitHubRunInfo
{
    [JsonPropertyName("id")]
    public long Id { get; set; }

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("conclusion")]
    public string? Conclusion { get; set; }

    [JsonPropertyName("display_title")]
    public string DisplayTitle { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("html_url")]
    public string HtmlUrl { get; set; } = string.Empty;

    [JsonPropertyName("created_at")]
    public DateTimeOffset CreatedAt { get; set; }

    [JsonPropertyName("run_started_at")]
    public DateTimeOffset? RunStartedAt { get; set; }

    [JsonPropertyName("updated_at")]
    public DateTimeOffset? UpdatedAt { get; set; }
}

public sealed class GitHubArtifactInfo
{
    public long Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public long SizeInBytes { get; set; }
    public bool Expired { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

public static class GitHubRunStates
{
    public const string Queued = "Queued";
    public const string InProgress = "In Progress";
    public const string Completed = "Completed";
    public const string Failed = "Failed";

    /// <summary>Maps a GitHub Actions run to the four states required by SUZ VPN.</summary>
    public static string Map(string? status, string? conclusion)
    {
        if (string.Equals(status, "completed", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(conclusion, "success", StringComparison.OrdinalIgnoreCase) ? Completed : Failed;
        }

        return string.Equals(status, "in_progress", StringComparison.OrdinalIgnoreCase) ? InProgress : Queued;
    }

    public static bool IsTerminal(string mappedState) => mappedState is Completed or Failed;
}

public sealed class GitHubDispatchInputs
{
    public string Action { get; set; } = "create";
    public string RequestId { get; set; } = string.Empty;
    public string ClientPublicKey { get; set; } = string.Empty;

    /// <summary>One-time X25519 public key; the backend seals the session envelope to it.</summary>
    public string? SealPublicKey { get; set; }

    public int TtlSeconds { get; set; } = SuzVpnConstants.DefaultSessionTtlSeconds;
    public string? ExcludeExitIp { get; set; }
    public string? Label { get; set; }
    public string? SessionId { get; set; }
    public string RequestedBy { get; set; } = "suz-vpn-windows";
}
