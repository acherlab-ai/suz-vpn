using System.Text.RegularExpressions;

namespace SuzVpn.Core.GitHub;

/// <summary>
/// Parsed GitHub repository reference. The client only asks the user for a repository link;
/// owner/repo, workflow file, API endpoint and default branch are derived from it.
/// </summary>
public sealed record GitHubRepoLink(string Owner, string Repo)
{
    public const string InvalidMessage = "Link repo GitHub không hợp lệ. Ví dụ: https://github.com/acherlab-ai/suz-vpn";

    private static readonly Regex OwnerRegex = new("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$", RegexOptions.Compiled);
    private static readonly Regex RepoRegex = new("^[A-Za-z0-9._-]{1,100}$", RegexOptions.Compiled);

    public string CanonicalUrl => $"https://github.com/{Owner}/{Repo}";

    public static bool TryParse(string? input, out GitHubRepoLink? link, out string? error)
    {
        link = null;
        error = null;
        var text = (input ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            error = "Chưa nhập link repo GitHub.";
            return false;
        }

        if (text.Length > 512)
        {
            error = InvalidMessage;
            return false;
        }

        string owner;
        string repo;
        if (text.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                error = InvalidMessage;
                return false;
            }

            if (!string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(uri.Host, "www.github.com", StringComparison.OrdinalIgnoreCase))
            {
                error = InvalidMessage;
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                error = InvalidMessage;
                return false;
            }

            var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length < 2)
            {
                error = InvalidMessage;
                return false;
            }

            owner = Uri.UnescapeDataString(segments[0]);
            repo = Uri.UnescapeDataString(segments[1]);
        }
        else if (text.StartsWith("git@github.com:", StringComparison.OrdinalIgnoreCase))
        {
            var trimmed = text["git@github.com:".Length..].Trim('/');
            var parts = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2)
            {
                error = InvalidMessage;
                return false;
            }

            owner = parts[0];
            repo = parts[1];
        }
        else
        {
            var trimmed = text.TrimEnd('/');
            if (trimmed.StartsWith("github.com/", StringComparison.OrdinalIgnoreCase))
            {
                trimmed = trimmed["github.com/".Length..];
            }
            else if (trimmed.StartsWith("www.github.com/", StringComparison.OrdinalIgnoreCase))
            {
                trimmed = trimmed["www.github.com/".Length..];
            }

            var parts = trimmed.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2)
            {
                error = InvalidMessage;
                return false;
            }

            owner = parts[0];
            repo = parts[1];
        }

        if (repo.EndsWith(".git", StringComparison.OrdinalIgnoreCase))
        {
            repo = repo[..^4];
        }

        if (!OwnerRegex.IsMatch(owner) || !RepoRegex.IsMatch(repo) || repo is "." or "..")
        {
            error = InvalidMessage;
            return false;
        }

        link = new GitHubRepoLink(owner, repo);
        return true;
    }

    public static GitHubRepoLink Parse(string input) =>
        TryParse(input, out var link, out var error) && link is not null
            ? link
            : throw new ArgumentException(error ?? InvalidMessage, nameof(input));
}
