using System.Text;
using SuzVpn.Core.Config;
using SuzVpn.Core.Crypto;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Models;
using SuzVpn.Core.Security;
using SuzVpn.Core.WireGuard;
using Xunit;

namespace SuzVpn.Core.Tests;

public class X25519Tests
{
    private static byte[] Hex(string value) => Convert.FromHexString(value);

    [Fact]
    public void Rfc7748_KeyExchangeVector_Matches()
    {
        var alicePrivate = Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        var bobPrivate = Hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        var alicePublic = X25519.GetPublicKey(alicePrivate);
        var bobPublic = X25519.GetPublicKey(bobPrivate);

        Assert.Equal("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", Convert.ToHexString(alicePublic).ToLowerInvariant());
        Assert.Equal("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", Convert.ToHexString(bobPublic).ToLowerInvariant());
        Assert.Equal("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", Convert.ToHexString(X25519.SharedSecret(alicePrivate, bobPublic)).ToLowerInvariant());
        Assert.Equal(Convert.ToHexString(X25519.SharedSecret(alicePrivate, bobPublic)), Convert.ToHexString(X25519.SharedSecret(bobPrivate, alicePublic)));
    }

    [Fact]
    public void GeneratedKeyPair_IsCanonicalAndDerivesPublicKey()
    {
        var pair = WireGuardKeys.GenerateKeyPair();
        Assert.True(WireGuardKeys.TryDecodeKey(pair.PrivateKey, out _));
        Assert.True(WireGuardKeys.TryDecodeKey(pair.PublicKey, out _));
        Assert.Equal(pair.PublicKey, WireGuardKeys.DerivePublicKeyBase64(pair.PrivateKey));
        Assert.NotEqual(pair.PrivateKey, WireGuardKeys.GenerateKeyPair().PrivateKey);
    }

    [Fact]
    public void TryDecodeKey_RejectsMalformedInput()
    {
        Assert.False(WireGuardKeys.TryDecodeKey(null, out _));
        Assert.False(WireGuardKeys.TryDecodeKey("not-a-key", out _));
        Assert.False(WireGuardKeys.TryDecodeKey(Convert.ToBase64String(new byte[31]), out _));
        Assert.False(WireGuardKeys.TryDecodeKey(Convert.ToBase64String(new byte[32]) + " ", out _));
    }
}

public class WireGuardConfigBuilderTests
{
    private static WireGuardConnectionInfo ValidConnection() => new()
    {
        Protocol = "wireguard",
        Endpoint = "vpn.example.com:51820",
        ServerPublicKey = Convert.ToBase64String(Enumerable.Repeat((byte)7, 32).ToArray()),
        ClientAddress = "10.66.0.2/32",
        AllowedIps = new List<string> { "0.0.0.0/1", "128.0.0.0/1" },
        Dns = new List<string> { "1.1.1.1", "1.0.0.1" },
        PresharedKey = Convert.ToBase64String(Enumerable.Repeat((byte)9, 32).ToArray()),
        Mtu = 1420,
        PersistentKeepalive = 25
    };

    private static string Key(byte value) => Convert.ToBase64String(Enumerable.Repeat(value, 32).ToArray());

    [Fact]
    public void Build_UsesSplitDefaultRoutes_AndNeverLiteralZeroPrefix()
    {
        var config = WireGuardConfigBuilder.Build(Key(3), ValidConnection());

        Assert.Contains("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1", config);
        Assert.DoesNotContain("0.0.0.0/0", config);
        Assert.DoesNotContain("::/0", config);
        Assert.Contains("Endpoint = vpn.example.com:51820", config);
        Assert.Contains("DNS = 1.1.1.1, 1.0.0.1", config);
        Assert.Contains("PersistentKeepalive = 25", config);
        Assert.Contains("PresharedKey = ", config);
    }

    [Fact]
    public void Build_RejectsLiteralZeroPrefix_ToAvoidWireGuardBuiltInFirewall()
    {
        var connection = ValidConnection();
        connection.AllowedIps = new List<string> { "0.0.0.0/0" };
        Assert.Throws<ArgumentException>(() => WireGuardConfigBuilder.Build(Key(3), connection));
    }

    [Theory]
    [InlineData("vpn.example.com:51820\r\nPostUp = calc")]
    [InlineData("vpn.example.com:0")]
    [InlineData("vpn.example.com")]
    [InlineData("vpn.example.com:99999")]
    [InlineData("bad host:51820")]
    public void Build_RejectsInvalidEndpoints(string endpoint)
    {
        var connection = ValidConnection();
        connection.Endpoint = endpoint;
        Assert.Throws<ArgumentException>(() => WireGuardConfigBuilder.Build(Key(3), connection));
    }

    [Fact]
    public void Build_RejectsNonPrivateClientAddress_AndNonStandardProtocol()
    {
        var connection = ValidConnection();
        connection.ClientAddress = "8.8.8.8/32";
        Assert.Throws<ArgumentException>(() => WireGuardConfigBuilder.Build(Key(3), connection));

        connection = ValidConnection();
        connection.Protocol = "openvpn";
        Assert.Throws<ArgumentException>(() => WireGuardConfigBuilder.Build(Key(3), connection));
    }

    [Fact]
    public void Build_RejectsInjectedDnsValue()
    {
        var connection = ValidConnection();
        connection.Dns = new List<string> { "1.1.1.1\nPostUp = whoami" };
        Assert.Throws<ArgumentException>(() => WireGuardConfigBuilder.Build(Key(3), connection));
    }

    [Theory]
    [InlineData("vpn.example.com:51820", "vpn.example.com", 51820)]
    [InlineData("203.0.113.5:51820", "203.0.113.5", 51820)]
    [InlineData("[2001:db8::1]:51820", "2001:db8::1", 51820)]
    public void TryParseEndpoint_AcceptsValidForms(string endpoint, string host, int port)
    {
        Assert.True(WireGuardConfigBuilder.TryParseEndpoint(endpoint, out var parsedHost, out var parsedPort));
        Assert.Equal(host, parsedHost);
        Assert.Equal(port, parsedPort);
    }
}

public class SecurityAndRedactionTests
{
    [Fact]
    public void SecretRedactor_ScrubsKeysTokensAndAuthorization()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)0xAB, 32).ToArray());
        var text = $"PrivateKey = {key}\nAuthorization: Bearer abc.def.ghi\nPresharedKey=abc\n";
        var scrubbed = SecretRedactor.Scrub(text);

        Assert.DoesNotContain(key, scrubbed);
        Assert.DoesNotContain("abc.def.ghi", scrubbed);
        Assert.DoesNotContain("PresharedKey=abc", scrubbed);
        Assert.Contains("[REDACTED]", scrubbed);
    }

    [Fact]
    public void SecretRedactor_ScrubsGitHubTokenShapes()
    {
        var ghp = "ghp_" + new string('A', 36);
        var pat = "github_pat_" + new string('B', 30);
        var scrubbed = SecretRedactor.Scrub($"token {ghp} and {pat}");
        Assert.DoesNotContain(ghp, scrubbed);
        Assert.DoesNotContain(pat, scrubbed);
    }

    [Fact]
    public void WindowsCredentialStore_RoundTripsSecret_AndDoesNotTouchOtherKeys()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var store = new WindowsCredentialStore();
        var key = $"test-{Guid.NewGuid():N}";
        var secret = "token-value-for-test-" + Guid.NewGuid().ToString("N");
        try
        {
            Assert.Null(store.GetSecret(key));
            store.SetSecret(key, secret);
            Assert.True(store.HasSecret(key));
            Assert.Equal(secret, store.GetSecret(key));
            store.SetSecret(key, secret + "-rotated");
            Assert.Equal(secret + "-rotated", store.GetSecret(key));
        }
        finally
        {
            store.DeleteSecret(key);
        }

        Assert.Null(store.GetSecret(key));
    }
}

public class AppConfigTests
{
    [Fact]
    public void ValidateForProvisioning_DirectModeRequiresHttpsAndApiToken()
    {
        var config = new AppConfig { BackendUrl = "http://vpn.example.com", ApiMode = "direct" };
        config.Normalize();
        var errors = config.ValidateForProvisioning(hasApiToken: false, hasGitHubToken: false);
        Assert.Contains(errors, e => e.Contains("HTTPS"));
        Assert.Contains(errors, e => e.Contains("API token"));
        Assert.DoesNotContain(errors, e => e.Contains("GitHub token"));
        Assert.DoesNotContain(errors, e => e.Contains("link repo"));

        config.BackendUrl = "http://127.0.0.1:8787";
        errors = config.ValidateForProvisioning(hasApiToken: true, hasGitHubToken: false);
        Assert.Empty(errors);
    }

    [Fact]
    public void ValidateForProvisioning_GitHubModeNeedsOnlyRepoLinkAndToken()
    {
        var config = new AppConfig { BackendUrl = "", ApiMode = "github", GitHubRepoUrl = "" };
        config.Normalize();
        var errors = config.ValidateForProvisioning(hasApiToken: false, hasGitHubToken: false);
        Assert.Contains(errors, e => e.Contains("link repo", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(errors, e => e.Contains("GitHub token"));
        Assert.DoesNotContain(errors, e => e.Contains("API token"));
        Assert.DoesNotContain(errors, e => e.Contains("Backend"));

        config.GitHubRepoUrl = "https://github.com/acherlab-ai/suz-vpn";
        errors = config.ValidateForProvisioning(hasApiToken: false, hasGitHubToken: true);
        Assert.Empty(errors);

        var invalid = new AppConfig { ApiMode = "github", GitHubRepoUrl = "https://gitlab.com/acherlab-ai/suz-vpn" };
        invalid.Normalize();
        errors = invalid.ValidateForProvisioning(hasApiToken: true, hasGitHubToken: true);
        Assert.Contains(errors, e => e.Contains("link repo", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Normalize_DerivesOwnerRepoAndFixedWorkflowFieldsFromRepoLink()
    {
        var config = new AppConfig
        {
            ApiMode = "github",
            GitHubRepoUrl = "https://github.com/acherlab-ai/suz-vpn.git",
            GitHubOwner = "stale-owner",
            GitHubRepo = "stale-repo",
            GitHubRef = "dev",
            GitHubWorkflowFile = "other.yml",
            GitHubApiBaseUrl = "https://evil.example",
            GitHubTimeoutSeconds = 5
        };
        config.Normalize();

        Assert.Equal("https://github.com/acherlab-ai/suz-vpn", config.GitHubRepoUrl);
        Assert.Equal("acherlab-ai", config.GitHubOwner);
        Assert.Equal("suz-vpn", config.GitHubRepo);
        Assert.Equal(string.Empty, config.GitHubRef);
        Assert.Equal(SuzVpnConstants.GitHubWorkflowFile, config.GitHubWorkflowFile);
        Assert.Equal(SuzVpnConstants.GitHubApiBaseUrl, config.GitHubApiBaseUrl);
        Assert.Equal(30, config.GitHubTimeoutSeconds);

        // Legacy configs that stored owner/repo separately still get a canonical link.
        var legacy = new AppConfig { ApiMode = "github", GitHubOwner = "acherlab-ai", GitHubRepo = "suz-vpn" };
        legacy.Normalize();
        Assert.Equal("https://github.com/acherlab-ai/suz-vpn", legacy.GitHubRepoUrl);
        Assert.Empty(legacy.ValidateForProvisioning(hasApiToken: false, hasGitHubToken: true));
    }

    [Fact]
    public void ParseProtectedIps_ReturnsOnlyValidIpv4()
    {
        var config = new AppConfig { ExtraProtectedIps = "203.0.113.5, 10.0.0.9, 203.0.113.5, nope, 2001:db8::1" };
        var ips = config.ParseProtectedIps();
        Assert.Equal(new[] { "203.0.113.5", "10.0.0.9" }, ips);
    }

    [Fact]
    public void ConfigStore_RoundTripsWithoutSecretFields()
    {
        var dir = Path.Combine(Path.GetTempPath(), "suz-vpn-tests-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ConfigStore(dir);
            var config = new AppConfig
            {
                BackendUrl = "https://vpn.example.com/",
                ApiMode = "github",
                GitHubRepoUrl = "https://github.com/acherlab-ai/suz-vpn",
                KillSwitchEnabled = false,
                ExtraProtectedIps = "203.0.113.5"
            };
            store.Save(config);
            var json = File.ReadAllText(store.ConfigPath);
            Assert.DoesNotContain("apiToken", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("githubToken", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ghp_", json);
            Assert.Contains("githubRepoUrl", json);

            var loaded = store.Load();
            Assert.Equal("https://vpn.example.com", loaded.BackendUrl);
            Assert.Equal("github", loaded.ApiMode);
            Assert.Equal("https://github.com/acherlab-ai/suz-vpn", loaded.GitHubRepoUrl);
            Assert.Equal("acherlab-ai", loaded.GitHubOwner);
            Assert.Equal("suz-vpn", loaded.GitHubRepo);
            Assert.False(loaded.KillSwitchEnabled);
            Assert.Equal("203.0.113.5", loaded.ExtraProtectedIps);
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }
}
