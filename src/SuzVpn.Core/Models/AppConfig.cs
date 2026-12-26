using System.Text.Json.Serialization;

namespace SuzVpn.Core;

public static class SuzVpnConstants
{
    public const string ProductName = "SUZ VPN";
    public const string Version = "1.0.0";
    public const string Protocol = "wireguard";
    public const int MaxSessionTtlSeconds = 21_600; // hard 6 hour ceiling
    public const int DefaultSessionTtlSeconds = 21_600;
    public const string ApiTokenCredentialKey = "api-token";
    public const string GitHubTokenCredentialKey = "github-token";
    public const string AllowedIpsWireGuard = "0.0.0.0/1, 128.0.0.0/1"; // see WireGuardConfigBuilder
    public const string TunnelName = "SuzVpn";
}

public static class ApiModes
{
    public const string Direct = "direct";
    public const string GitHub = "github";

    public static bool IsValid(string? value) => value is Direct or GitHub;
}

public sealed class AppConfig
{
    public string BackendUrl { get; set; } = string.Empty;
    public string ApiMode { get; set; } = ApiModes.Direct;
    public string GitHubOwner { get; set; } = string.Empty;
    public string GitHubRepo { get; set; } = string.Empty;
    public string GitHubRef { get; set; } = "main";
    public string GitHubWorkflowFile { get; set; } = "vpn-session.yml";
    public string GitHubApiBaseUrl { get; set; } = "https://api.github.com";
    public bool KillSwitchEnabled { get; set; } = true;
    public string ExtraProtectedIps { get; set; } = string.Empty;
    public int SessionTtlSeconds { get; set; } = SuzVpnConstants.DefaultSessionTtlSeconds;
    public int GitHubTimeoutSeconds { get; set; } = 180;
    public string IpCheckUrl { get; set; } = "https://api.ipify.org?format=json";
    public string PingTarget { get; set; } = "1.1.1.1";
    public string WireGuardDirectory { get; set; } = string.Empty;
    public string SessionLabel { get; set; } = string.Empty;

    [JsonIgnore]
    public bool IsGitHubMode => string.Equals(ApiMode, ApiModes.GitHub, StringComparison.OrdinalIgnoreCase);

    public AppConfig Normalize()
    {
        BackendUrl = (BackendUrl ?? string.Empty).Trim().TrimEnd('/');
        ApiMode = ApiModes.IsValid(ApiMode?.ToLowerInvariant()) ? ApiMode!.ToLowerInvariant() : ApiModes.Direct;
        GitHubOwner = (GitHubOwner ?? string.Empty).Trim();
        GitHubRepo = (GitHubRepo ?? string.Empty).Trim();
        GitHubRef = string.IsNullOrWhiteSpace(GitHubRef) ? "main" : GitHubRef.Trim();
        GitHubWorkflowFile = string.IsNullOrWhiteSpace(GitHubWorkflowFile) ? "vpn-session.yml" : GitHubWorkflowFile.Trim();
        GitHubApiBaseUrl = string.IsNullOrWhiteSpace(GitHubApiBaseUrl) ? "https://api.github.com" : GitHubApiBaseUrl.Trim().TrimEnd('/');
        ExtraProtectedIps = (ExtraProtectedIps ?? string.Empty).Trim();
        SessionTtlSeconds = Math.Clamp(SessionTtlSeconds, 60, SuzVpnConstants.MaxSessionTtlSeconds);
        GitHubTimeoutSeconds = Math.Clamp(GitHubTimeoutSeconds, 30, 600);
        IpCheckUrl = string.IsNullOrWhiteSpace(IpCheckUrl) ? "https://api.ipify.org?format=json" : IpCheckUrl.Trim();
        PingTarget = string.IsNullOrWhiteSpace(PingTarget) ? "1.1.1.1" : PingTarget.Trim();
        WireGuardDirectory = (WireGuardDirectory ?? string.Empty).Trim();
        SessionLabel = (SessionLabel ?? string.Empty).Trim();
        return this;
    }

    /// <summary>Returns configuration problems that block creating a VPN session.</summary>
    public IReadOnlyList<string> ValidateForProvisioning(bool hasApiToken, bool hasGitHubToken)
    {
        var errors = new List<string>();
        if (!Uri.TryCreate(BackendUrl, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && !IsLoopbackHttp(uri)))
        {
            errors.Add("Backend URL phải là HTTPS (HTTP chỉ được phép với localhost).");
        }

        if (!ApiModes.IsValid(ApiMode))
        {
            errors.Add("Chế độ API không hợp lệ.");
        }

        if (!hasApiToken)
        {
            errors.Add("Chưa lưu API token trong Windows Credential Manager.");
        }

        if (IsGitHubMode)
        {
            if (string.IsNullOrWhiteSpace(GitHubOwner) || string.IsNullOrWhiteSpace(GitHubRepo))
            {
                errors.Add("Cần nhập GitHub owner và repository cho chế độ GitHub Actions.");
            }

            if (string.IsNullOrWhiteSpace(GitHubRef) || string.IsNullOrWhiteSpace(GitHubWorkflowFile))
            {
                errors.Add("Cần nhập GitHub ref và workflow file.");
            }

            if (!Uri.TryCreate(GitHubApiBaseUrl, UriKind.Absolute, out var ghUri) || ghUri.Scheme != Uri.UriSchemeHttps)
            {
                errors.Add("GitHub API URL phải là HTTPS.");
            }

            if (!hasGitHubToken)
            {
                errors.Add("Chưa lưu GitHub token trong Windows Credential Manager.");
            }
        }

        return errors;
    }

    public static bool IsLoopbackHttp(Uri uri)
    {
        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            return true;
        }

        if (uri.Scheme != Uri.UriSchemeHttp)
        {
            return false;
        }

        return uri.IsLoopback || string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase);
    }

    public IReadOnlyList<string> ParseProtectedIps()
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(ExtraProtectedIps))
        {
            return result;
        }

        foreach (var part in ExtraProtectedIps.Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (System.Net.IPAddress.TryParse(part.Trim(), out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                var text = ip.ToString();
                if (!result.Contains(text))
                {
                    result.Add(text);
                }
            }
        }

        return result;
    }

    public AppConfig Clone() => (AppConfig)MemberwiseClone();
}
