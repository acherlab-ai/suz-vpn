using SuzVpn.Core.GitHub;
using Xunit;

namespace SuzVpn.Core.Tests;

public class GitHubRepoLinkTests
{
    [Theory]
    [InlineData("https://github.com/acherlab-ai/suz-vpn", "acherlab-ai", "suz-vpn")]
    [InlineData("https://github.com/acherlab-ai/suz-vpn/", "acherlab-ai", "suz-vpn")]
    [InlineData("https://github.com/acherlab-ai/suz-vpn.git", "acherlab-ai", "suz-vpn")]
    [InlineData("http://github.com/acherlab-ai/suz-vpn", "acherlab-ai", "suz-vpn")]
    [InlineData("https://www.github.com/acherlab-ai/suz-vpn", "acherlab-ai", "suz-vpn")]
    [InlineData("https://github.com/acherlab-ai/suz-vpn/tree/main", "acherlab-ai", "suz-vpn")]
    [InlineData("github.com/acherlab-ai/suz-vpn", "acherlab-ai", "suz-vpn")]
    [InlineData("acherlab-ai/suz-vpn", "acherlab-ai", "suz-vpn")]
    [InlineData("git@github.com:acherlab-ai/suz-vpn.git", "acherlab-ai", "suz-vpn")]
    [InlineData("  https://github.com/acherlab-ai/suz-vpn  ", "acherlab-ai", "suz-vpn")]
    public void TryParse_AcceptsRepoLinksAndDerivesOwnerRepo(string input, string owner, string repo)
    {
        Assert.True(GitHubRepoLink.TryParse(input, out var link, out var error));
        Assert.Null(error);
        Assert.NotNull(link);
        Assert.Equal(owner, link!.Owner);
        Assert.Equal(repo, link.Repo);
        Assert.Equal($"https://github.com/{owner}/{repo}", link.CanonicalUrl);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("acherlab-ai")]
    [InlineData("https://gitlab.com/acherlab-ai/suz-vpn")]
    [InlineData("https://github.com.evil.test/acherlab-ai/suz-vpn")]
    [InlineData("https://github.com/acherlab-ai")]
    [InlineData("https://user:pass@github.com/acherlab-ai/suz-vpn")]
    [InlineData("ftp://github.com/acherlab-ai/suz-vpn")]
    [InlineData("git@github.com:acherlab-ai")]
    [InlineData("acherlab-ai/suz-vpn/extra")]
    [InlineData("acherlab-ai/..")]
    [InlineData("https://github.com/%2e%2e/suz-vpn")]
    [InlineData("-acherlab-ai/suz-vpn")]
    public void TryParse_RejectsUnsupportedOrMalformedLinks(string? input)
    {
        Assert.False(GitHubRepoLink.TryParse(input, out var link, out var error));
        Assert.Null(link);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void EmptyInput_HasSpecificMissingLinkMessage()
    {
        Assert.False(GitHubRepoLink.TryParse("", out _, out var error));
        Assert.Contains("Chưa nhập link repo", error);
    }
}
