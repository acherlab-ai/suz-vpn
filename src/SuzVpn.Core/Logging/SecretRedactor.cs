using System.Text.RegularExpressions;

namespace SuzVpn.Core.Logging;

/// <summary>
/// Defense-in-depth redaction for anything that might reach a log sink. Callers must still never pass secrets.
/// </summary>
public static partial class SecretRedactor
{
    public static string Scrub(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var result = text;
        // Mask complete authorization values first so "Authorization: Bearer <token>"
        // cannot leave the token behind after key/value redaction.
        result = BearerPattern().Replace(result, "Bearer [REDACTED]");
        result = KeyValuePattern().Replace(result, "$1 [REDACTED]");
        result = GitHubTokenPattern().Replace(result, "[REDACTED_GITHUB_TOKEN]");
        result = ApiTokenLikePattern().Replace(result, "[REDACTED_TOKEN]");
        result = WireGuardKeyPattern().Replace(result, "[REDACTED_KEY]");
        return result;
    }

    [GeneratedRegex(@"(?i)\b(private\s*key|preshared\s*key|pre-shared\s*key|psk|api[_-]?token|access[_-]?token|auth[_-]?token|authorization|password|secret)\b\s*[:=]\s*[^\s,;]+")]
    private static partial Regex KeyValuePattern();

    [GeneratedRegex(@"(?i)\bBearer\s+[A-Za-z0-9._\-~+/]+=*")]
    private static partial Regex BearerPattern();

    [GeneratedRegex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")]
    private static partial Regex GitHubTokenPattern();

    [GeneratedRegex(@"\bsuzk_[A-Za-z0-9]{20,}\b")]
    private static partial Regex ApiTokenLikePattern();

    // 32-byte WireGuard keys are standard base64 and are exactly 44 characters long.
    [GeneratedRegex(@"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")]
    private static partial Regex WireGuardKeyPattern();
}
