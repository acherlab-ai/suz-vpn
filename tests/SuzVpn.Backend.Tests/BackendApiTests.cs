using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using SuzVpn.Backend;
using SuzVpn.Backend.Services;
using SuzVpn.Backend.Services.WireGuard;
using SuzVpn.Core.Crypto;
using Xunit;

namespace SuzVpn.Backend.Tests;

internal static class TestIds
{
    public const string Token = "test-api-token-0123456789-abcdefghijklmnop";
    public const string WrongToken = "wrong-token-0123456789-abcdefghijklmnop";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };

    public static string NewPublicKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static string NewRequestId() => "req_" + Guid.NewGuid().ToString("N")[..16];

    public static bool IsCanonical32ByteKey(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length != 44)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromBase64String(value);
            return bytes.Length == 32 && string.Equals(Convert.ToBase64String(bytes), value, StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

public sealed class TestTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public TestTimeProvider(DateTimeOffset start) => _utcNow = start;

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta) => _utcNow += delta;
}

public sealed class BackendFactory : WebApplicationFactory<Program>
{
    private static readonly DateTimeOffset StartTime = DateTimeOffset.Parse("2026-01-10T08:00:00+00:00", CultureInfo.InvariantCulture);
    private readonly Dictionary<string, string?> _settings;
    private readonly bool _ownsDataDirectory;

    public BackendFactory(
        IDictionary<string, string?>? overrides = null,
        string? dataDirectory = null,
        TestTimeProvider? timeProvider = null)
    {
        _ownsDataDirectory = dataDirectory is null;
        DataDirectory = dataDirectory ?? Path.Combine(Path.GetTempPath(), "suz-vpn-backend-tests", Guid.NewGuid().ToString("N"));
        TimeProvider = timeProvider ?? new TestTimeProvider(StartTime);
        _settings = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["SUZ_API_TOKEN"] = TestIds.Token,
            ["SUZ_ENDPOINT"] = "vpn.test.example:51820",
            ["SUZ_EXIT_IPS"] = "203.0.113.10,203.0.113.20",
            ["SUZ_DATA_DIR"] = DataDirectory,
            ["SUZ_WG_DRIVER"] = "memory",
            ["SUZ_WG_INTERFACE"] = "wg0",
            ["SUZ_WAN_INTERFACE"] = "eth0",
            ["SUZ_TUNNEL_SUBNET"] = "10.66.0.0/24",
            ["SUZ_MAX_ACTIVE_SESSIONS"] = "2",
            ["SUZ_MAX_TTL_SECONDS"] = "21600",
            ["SUZ_SWEEP_INTERVAL_SECONDS"] = "1"
        };

        if (overrides is not null)
        {
            foreach (var pair in overrides)
            {
                _settings[pair.Key] = pair.Value;
            }
        }
    }

    public string DataDirectory { get; }
    public TestTimeProvider TimeProvider { get; }

    public InMemoryWireGuardDriver Driver => (InMemoryWireGuardDriver)Services.GetRequiredService<IWireGuardDriver>();

    public HttpClient CreateAuthedClient(string? token = TestIds.Token)
    {
        var client = CreateClient();
        if (token is not null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return client;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach (var pair in _settings)
        {
            builder.UseSetting(pair.Key, pair.Value);
        }

        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(_settings));
        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(TimeProvider);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing && _ownsDataDirectory)
        {
            TryDeleteDirectory(DataDirectory);
        }
    }

    public static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

internal static class HttpAssertions
{
    public static async Task<T> ReadAsync<T>(HttpResponseMessage response)
    {
        var stream = await response.Content.ReadAsStreamAsync();
        var value = await JsonSerializer.DeserializeAsync<T>(stream, TestIds.Json);
        Assert.NotNull(value);
        return value!;
    }

    public static async Task<SessionEnvelopeDto> CreateSessionAsync(HttpClient client, string requestId, string clientPublicKey, int? ttl = null, string? excludeExitIp = null, string? label = null)
    {
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = clientPublicKey,
            TtlSeconds = ttl,
            ExcludeExitIp = excludeExitIp,
            Label = label
        });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return await ReadAsync<SessionEnvelopeDto>(response);
    }

    public static async Task<string> ErrorCodeAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(raw);
        return document.RootElement.GetProperty("error").GetProperty("code").GetString() ?? string.Empty;
    }
}

public class BackendAuthenticationAndHealthTests
{
    [Fact]
    public async Task Healthz_IsPublic_AndReturnsOk()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/healthz");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var raw = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(raw);
        Assert.Equal("ok", document.RootElement.GetProperty("status").GetString());
        Assert.Equal("1.1.0", document.RootElement.GetProperty("version").GetString());
        Assert.DoesNotContain("preshared", raw, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task V1Endpoints_RequireBearerToken()
    {
        using var factory = new BackendFactory();
        using var anonymous = factory.CreateClient();

        var endpoints = new[]
        {
            () => anonymous.GetAsync("/v1/status"),
            () => anonymous.GetAsync("/v1/sessions"),
            () => anonymous.GetAsync("/v1/sessions/suz_missing"),
            () => anonymous.GetAsync("/v1/sessions/by-request/req_missing"),
            () => anonymous.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto()),
            () => anonymous.DeleteAsync("/v1/sessions/suz_missing")
        };

        foreach (var call in endpoints)
        {
            var response = await call();
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString());
            Assert.Equal("unauthorized", await HttpAssertions.ErrorCodeAsync(response));
        }

        using var wrong = factory.CreateAuthedClient(TestIds.WrongToken);
        var wrongResponse = await wrong.GetAsync("/v1/status");
        Assert.Equal(HttpStatusCode.Unauthorized, wrongResponse.StatusCode);
        Assert.Equal("unauthorized", await HttpAssertions.ErrorCodeAsync(wrongResponse));
        Assert.DoesNotContain(TestIds.WrongToken, await wrongResponse.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Status_WithValidToken_ReportsPoolAndLimits()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        var response = await client.GetAsync("/v1/status");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var status = await HttpAssertions.ReadAsync<BackendStatusDto>(response);
        Assert.Equal("ok", status.Status);
        Assert.Equal("1.1.0", status.Version);
        Assert.Equal(0, status.ActiveSessions);
        Assert.Equal(2, status.MaxSessions);
        Assert.Equal(2, status.ExitIpCount);
        Assert.Equal(factory.TimeProvider.GetUtcNow(), status.ServerTime);
    }
}

public class BackendSessionLifecycleTests
{
    [Fact]
    public async Task CreateSession_ReturnsValidatedWireGuardEnvelope_AndInstallsPeer()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var publicKey = TestIds.NewPublicKey();
        var requestId = TestIds.NewRequestId();

        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = publicKey,
            TtlSeconds = 3600,
            Label = "unit test"
        });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var envelope = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(response);

        Assert.StartsWith("suz_", envelope.Session.Id, StringComparison.Ordinal);
        Assert.Equal(requestId, envelope.Session.RequestId);
        Assert.Equal("active", envelope.Session.Status);
        Assert.Equal(3600, envelope.Session.TtlSeconds);
        Assert.Equal(factory.TimeProvider.GetUtcNow(), envelope.Session.CreatedAt);
        Assert.Equal(factory.TimeProvider.GetUtcNow().AddSeconds(3600), envelope.Session.ExpiresAt);
        Assert.Contains(envelope.Session.ExitIp, new[] { "203.0.113.10", "203.0.113.20" });
        Assert.Equal(publicKey, envelope.Session.ClientPublicKey);
        Assert.Equal("unit test", envelope.Session.Label);
        Assert.Equal(factory.TimeProvider.GetUtcNow(), envelope.ServerTime);

        var connection = envelope.Connection;
        Assert.NotNull(connection);
        Assert.Equal("wireguard", connection!.Protocol);
        Assert.Equal("vpn.test.example:51820", connection.Endpoint);
        Assert.Equal(factory.Driver.GetServerPublicKey(), connection.ServerPublicKey);
        Assert.True(TestIds.IsCanonical32ByteKey(connection.ServerPublicKey));
        Assert.Equal("10.66.0.2/32", connection.ClientAddress);
        Assert.Equal(new[] { "0.0.0.0/1", "128.0.0.0/1" }, connection.AllowedIps);
        Assert.Equal(new[] { "1.1.1.1", "1.0.0.1" }, connection.Dns);
        Assert.True(TestIds.IsCanonical32ByteKey(connection.PresharedKey));
        Assert.Equal(1420, connection.Mtu);
        Assert.Equal(25, connection.PersistentKeepalive);

        var peer = Assert.Single(factory.Driver.Peers);
        Assert.Equal(publicKey, peer.Key);
        Assert.Equal("10.66.0.2", peer.Value.ClientAddress);
        Assert.Equal(envelope.Session.ExitIp, peer.Value.ExitIp);
        Assert.Equal(connection.PresharedKey, peer.Value.PresharedKey);
        Assert.Equal(1, factory.Driver.AddCalls);
    }

    [Fact]
    public async Task CreateSession_IsIdempotentForSameRequestIdAndKey()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var publicKey = TestIds.NewPublicKey();
        var requestId = TestIds.NewRequestId();

        var first = await HttpAssertions.CreateSessionAsync(client, requestId, publicKey);
        var second = await HttpAssertions.CreateSessionAsync(client, requestId, publicKey);

        Assert.Equal(first.Session.Id, second.Session.Id);
        Assert.Equal(first.Connection!.PresharedKey, second.Connection!.PresharedKey);
        Assert.Equal(1, factory.Driver.AddCalls);
        Assert.Single(factory.Driver.Peers);
        var fetched = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/by-request/{requestId}"));
        Assert.Equal(requestId, fetched.Session.RequestId);
        Assert.Equal(first.Session.Id, fetched.Session.Id);
    }

    [Fact]
    public async Task CreateSession_RejectsRequestIdReuseWithDifferentKey_AndDuplicateActiveKey()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var publicKey = TestIds.NewPublicKey();
        var requestId = TestIds.NewRequestId();
        await HttpAssertions.CreateSessionAsync(client, requestId, publicKey);

        var reused = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600
        });
        Assert.Equal(HttpStatusCode.Conflict, reused.StatusCode);
        Assert.Equal("request_conflict", await HttpAssertions.ErrorCodeAsync(reused));

        var duplicateKey = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = publicKey,
            TtlSeconds = 600
        });
        Assert.Equal(HttpStatusCode.Conflict, duplicateKey.StatusCode);
        Assert.Equal("request_conflict", await HttpAssertions.ErrorCodeAsync(duplicateKey));
        Assert.Single(factory.Driver.Peers);
    }

    [Fact]
    public async Task CreateSession_AssignsDistinctTunnelAddresses()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        var first = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        var second = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());

        Assert.Equal("10.66.0.2/32", first.Connection!.ClientAddress);
        Assert.Equal("10.66.0.3/32", second.Connection!.ClientAddress);
        Assert.NotEqual(first.Session.Id, second.Session.Id);
        Assert.Equal(2, factory.Driver.Peers.Count);
    }

    [Fact]
    public async Task CreateSession_EnforcesMaxActiveSessions_UntilRevoked()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var first = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());

        var third = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600
        });
        Assert.Equal(HttpStatusCode.Conflict, third.StatusCode);
        Assert.Equal("max_sessions", await HttpAssertions.ErrorCodeAsync(third));
        Assert.Equal(2, factory.Driver.Peers.Count);

        var revoke = await client.DeleteAsync($"/v1/sessions/{first.Session.Id}");
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        var status = await HttpAssertions.ReadAsync<BackendStatusDto>(await client.GetAsync("/v1/status"));
        Assert.Equal(1, status.ActiveSessions);

        var afterRevoke = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        Assert.Equal("active", afterRevoke.Session.Status);
        Assert.Equal(2, factory.Driver.Peers.Count);
    }

    [Theory]
    [InlineData("not-a-key", "req_valid_0001", 600)]
    [InlineData("", "req_valid_0001", 600)]
    [InlineData(null, "req_valid_0001", 600)]
    public async Task CreateSession_RejectsInvalidPublicKey(string? clientPublicKey, string requestId, int? ttl)
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = clientPublicKey,
            TtlSeconds = ttl
        });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
    }

    [Theory]
    [InlineData("short")]
    [InlineData("bad id with spaces")]
    [InlineData("bad/id")]
    public async Task CreateSession_RejectsInvalidRequestId(string requestId)
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600
        });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
    }

    [Fact]
    public async Task CreateSession_ClampsTtlToSixHours_AndRejectsNonPositiveTtl()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        var envelope = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), ttl: 999_999);
        Assert.Equal(21_600, envelope.Session.TtlSeconds);
        Assert.Equal(factory.TimeProvider.GetUtcNow().AddHours(6), envelope.Session.ExpiresAt);

        var zero = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 0
        });
        Assert.Equal(HttpStatusCode.BadRequest, zero.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(zero));

        var negative = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = -1
        });
        Assert.Equal(HttpStatusCode.BadRequest, negative.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(negative));
    }

    [Fact]
    public async Task CreateSession_DefaultsToSixHourMaximum()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var envelope = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        Assert.Equal(21_600, envelope.Session.TtlSeconds);
    }

    [Fact]
    public async Task CreateSession_RejectsMalformedJson_AndOverlongLabel()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        using var badJson = new StringContent("{not valid json", Encoding.UTF8, "application/json");
        var malformed = await client.PostAsync("/v1/sessions", badJson);
        Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(malformed));

        var longLabel = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600,
            Label = new string('x', 65)
        });
        Assert.Equal(HttpStatusCode.BadRequest, longLabel.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(longLabel));
        Assert.Empty(factory.Driver.Peers);
    }
}

public class BackendSealedSessionTests
{
    private static byte[] OpenSealed(SealedSessionResponseDto response, byte[] sealPrivateKey, string requestId)
    {
        Assert.NotNull(response.Sealed);
        return EnvelopeSealer.Open(response.Sealed, sealPrivateKey, requestId);
    }

    [Fact]
    public async Task CreateSession_WithSealPublicKey_ReturnsSealedEnvelopeWithoutPlaintextConnection()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var requestId = TestIds.NewRequestId();
        var clientPublicKey = TestIds.NewPublicKey();
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var sealPublicKey = EnvelopeSealer.EncodePublicKey(sealPrivateKey);

        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = clientPublicKey,
            SealPublicKey = sealPublicKey,
            TtlSeconds = 3600,
            Label = "sealed unit test"
        });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var raw = await response.Content.ReadAsStringAsync();
        using (var document = JsonDocument.Parse(raw))
        {
            var root = document.RootElement;
            Assert.False(root.TryGetProperty("connection", out _));
            Assert.False(root.TryGetProperty("presharedKey", out _));
            Assert.False(root.TryGetProperty("serverPublicKey", out _));
            Assert.Equal("active", root.GetProperty("session").GetProperty("status").GetString());
            Assert.Equal(JsonValueKind.Object, root.GetProperty("sealed").ValueKind);
        }

        var sealedResponse = JsonSerializer.Deserialize<SealedSessionResponseDto>(raw, TestIds.Json)!;
        Assert.NotNull(sealedResponse.Session);
        Assert.NotNull(sealedResponse.Sealed);
        Assert.Equal(requestId, sealedResponse.Session.RequestId);
        Assert.Equal(clientPublicKey, sealedResponse.Session.ClientPublicKey);
        Assert.Equal("sealed unit test", sealedResponse.Session.Label);
        Assert.Equal(3600, sealedResponse.Session.TtlSeconds);
        Assert.Equal("X25519-HKDF-SHA256-AES-256-GCM", sealedResponse.Sealed.Algorithm);
        Assert.Equal(1, sealedResponse.Sealed.Version);
        Assert.DoesNotContain("presharedKey", raw, StringComparison.OrdinalIgnoreCase);

        var plaintext = OpenSealed(sealedResponse, sealPrivateKey, requestId);
        SessionEnvelopeDto envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SessionEnvelopeDto>(plaintext, TestIds.Json)!;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        Assert.NotNull(envelope.Connection);
        Assert.Equal("wireguard", envelope.Connection!.Protocol);
        Assert.Equal(sealedResponse.Session.Id, envelope.Session.Id);
        Assert.Equal(sealedResponse.Session.ExitIp, envelope.Session.ExitIp);
        Assert.Equal(factory.TimeProvider.GetUtcNow(), envelope.ServerTime);
        Assert.True(TestIds.IsCanonical32ByteKey(envelope.Connection.PresharedKey));
        Assert.Equal(envelope.Session.ExitIp, envelope.Session.ExitIp);

        var peer = Assert.Single(factory.Driver.Peers);
        Assert.Equal(clientPublicKey, peer.Key);
        Assert.Equal(peer.Value.PresharedKey, envelope.Connection.PresharedKey);
        Assert.Equal(peer.Value.ExitIp, envelope.Session.ExitIp);
    }

    [Fact]
    public async Task CreateSession_WithSealPublicKey_IsIdempotentAndCanBeSealedToAnotherEphemeralKey()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var requestId = TestIds.NewRequestId();
        var clientPublicKey = TestIds.NewPublicKey();
        var firstPrivate = X25519.GeneratePrivateKey();
        var secondPrivate = X25519.GeneratePrivateKey();

        async Task<SealedSessionResponseDto> CreateAsync(byte[] privateKey)
        {
            var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
            {
                RequestId = requestId,
                ClientPublicKey = clientPublicKey,
                SealPublicKey = EnvelopeSealer.EncodePublicKey(privateKey),
                TtlSeconds = 3600
            });
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            return (await HttpAssertions.ReadAsync<SealedSessionResponseDto>(response))!;
        }

        var first = await CreateAsync(firstPrivate);
        var second = await CreateAsync(secondPrivate);

        Assert.Equal(first.Session.Id, second.Session.Id);
        Assert.NotEqual(first.Sealed!.EphemeralPublicKey, second.Sealed!.EphemeralPublicKey);
        var firstPlain = OpenSealed(first, firstPrivate, requestId);
        var secondPlain = OpenSealed(second, secondPrivate, requestId);
        SessionEnvelopeDto firstEnvelope;
        SessionEnvelopeDto secondEnvelope;
        try
        {
            firstEnvelope = JsonSerializer.Deserialize<SessionEnvelopeDto>(firstPlain, TestIds.Json)!;
            secondEnvelope = JsonSerializer.Deserialize<SessionEnvelopeDto>(secondPlain, TestIds.Json)!;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(firstPlain);
            CryptographicOperations.ZeroMemory(secondPlain);
        }

        Assert.Equal(firstEnvelope.Connection!.PresharedKey, secondEnvelope.Connection!.PresharedKey);
        Assert.Equal(1, factory.Driver.AddCalls);
        Assert.Single(factory.Driver.Peers);

        // The first client key cannot open the second response.
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(second.Sealed, firstPrivate, requestId));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-key")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=")]
    public async Task CreateSession_WithInvalidSealPublicKey_IsRejectedBeforeCreatingSession(string? sealPublicKey)
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            SealPublicKey = sealPublicKey,
            TtlSeconds = 600
        });

        if (sealPublicKey is null or "")
        {
            // Empty/missing sealing key keeps the legacy plaintext contract.
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            var legacy = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(response);
            Assert.NotNull(legacy.Connection);
            Assert.Single(factory.Driver.Peers);
            return;
        }

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
        var raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("preshared", raw, StringComparison.OrdinalIgnoreCase);
        var status = await HttpAssertions.ReadAsync<BackendStatusDto>(await client.GetAsync("/v1/status"));
        Assert.Equal(0, status.ActiveSessions);
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("bad request id")]
    [InlineData("bad/request")]
    public async Task CreateSession_WithSealPublicKey_RequiresValidRequestIdBeforeCreatingSession(string requestId)
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = TestIds.NewPublicKey(),
            SealPublicKey = EnvelopeSealer.EncodePublicKey(X25519.GeneratePrivateKey()),
            TtlSeconds = 600
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
    }

    [Fact]
    public async Task CreateSession_WithWhitespacePaddedSealKey_IsRejectedAsNonCanonical()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var key = EnvelopeSealer.EncodePublicKey(X25519.GeneratePrivateKey());
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            SealPublicKey = " " + key,
            TtlSeconds = 600
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(factory.Driver.Peers);
    }
}

public class BackendExitIpRotationTests
{
    [Fact]
    public async Task CreateSession_ExcludeExitIp_SelectsDifferentExitIp()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        var first = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        Assert.Equal("203.0.113.10", first.Session.ExitIp);

        var second = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), excludeExitIp: first.Session.ExitIp);
        Assert.Equal("203.0.113.20", second.Session.ExitIp);
        Assert.NotEqual(first.Session.ExitIp, second.Session.ExitIp);
        Assert.Equal(2, factory.Driver.Peers.Count);

        var peer = factory.Driver.Peers[second.Session.ClientPublicKey!];
        Assert.Equal("203.0.113.20", peer.ExitIp);
    }

    [Fact]
    public async Task CreateSession_ExcludeOnlyExitIp_ReturnsNoAlternateExit_WithoutSideEffects()
    {
        using var factory = new BackendFactory(new Dictionary<string, string?> { ["SUZ_EXIT_IPS"] = "203.0.113.10" });
        using var client = factory.CreateAuthedClient();

        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600,
            ExcludeExitIp = "203.0.113.10"
        });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("no_alternate_exit", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
        Assert.Equal(0, factory.Driver.AddCalls);

        var list = await HttpAssertions.ReadAsync<SessionListResponse>(await client.GetAsync("/v1/sessions"));
        Assert.Empty(list.Sessions);

        // The failed rotation must not consume the request id or the exit IP.
        var retry = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        Assert.Equal("203.0.113.10", retry.Session.ExitIp);
    }

    [Fact]
    public async Task CreateSession_InvalidExcludeExitIp_ReturnsBadRequest()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var response = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = TestIds.NewRequestId(),
            ClientPublicKey = TestIds.NewPublicKey(),
            TtlSeconds = 600,
            ExcludeExitIp = "not-an-ip"
        });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_request", await HttpAssertions.ErrorCodeAsync(response));
        Assert.Empty(factory.Driver.Peers);
    }

    [Fact]
    public async Task Rotation_PrefersLeastUsedExitIp_BeforeCursor()
    {
        using var factory = new BackendFactory(new Dictionary<string, string?>
        {
            ["SUZ_EXIT_IPS"] = "203.0.113.10,203.0.113.20",
            ["SUZ_MAX_ACTIVE_SESSIONS"] = "3"
        });
        using var client = factory.CreateAuthedClient();

        // Excluding .10 for the first two requests keeps choosing .20, then a non-excluded request
        // should prefer the unused .10 instead of round-robin into the loaded .20.
        await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), excludeExitIp: "203.0.113.10");
        await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), excludeExitIp: "203.0.113.10");
        var third = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey());
        Assert.Equal("203.0.113.10", third.Session.ExitIp);
    }

    private sealed class SessionListResponse
    {
        public List<SessionSummaryDto> Sessions { get; set; } = new();
    }
}

public class BackendRevocationAndExpiryTests
{
    [Fact]
    public async Task Revoke_HidesConnectionSecret_RemovesPeer_AndIsIdempotent()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var publicKey = TestIds.NewPublicKey();
        var requestId = TestIds.NewRequestId();
        var created = await HttpAssertions.CreateSessionAsync(client, requestId, publicKey);
        var psk = created.Connection!.PresharedKey;
        var sessionId = created.Session.Id;

        var revoke = await client.DeleteAsync($"/v1/sessions/{sessionId}");
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        var revokeRaw = await revoke.Content.ReadAsStringAsync();
        Assert.DoesNotContain("presharedKey", revokeRaw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(psk, revokeRaw, StringComparison.Ordinal);
        using (var document = JsonDocument.Parse(revokeRaw))
        {
            Assert.Equal("revoked", document.RootElement.GetProperty("session").GetProperty("status").GetString());
        }

        Assert.Empty(factory.Driver.Peers);

        var repeated = await client.DeleteAsync($"/v1/sessions/{sessionId}");
        Assert.Equal(HttpStatusCode.OK, repeated.StatusCode);
        Assert.Equal(1, factory.Driver.RemoveCalls);

        var get = await client.GetAsync($"/v1/sessions/{sessionId}");
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        var getRaw = await get.Content.ReadAsStringAsync();
        Assert.DoesNotContain("presharedKey", getRaw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(psk, getRaw, StringComparison.Ordinal);
        Assert.DoesNotContain("serverPublicKey", getRaw, StringComparison.OrdinalIgnoreCase);
        var envelope = JsonSerializer.Deserialize<SessionEnvelopeDto>(getRaw, TestIds.Json)!;
        Assert.Equal("revoked", envelope.Session.Status);
        Assert.Null(envelope.Connection);

        var byRequest = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/by-request/{requestId}"));
        Assert.Equal("revoked", byRequest.Session.Status);
        Assert.Null(byRequest.Connection);

        var listRaw = await client.GetStringAsync("/v1/sessions");
        Assert.DoesNotContain("presharedKey", listRaw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(psk, listRaw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnknownSession_ReturnsNotFoundEnvelope()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();

        var get = await client.GetAsync("/v1/sessions/suz_does_not_exist");
        Assert.Equal(HttpStatusCode.NotFound, get.StatusCode);
        Assert.Equal("not_found", await HttpAssertions.ErrorCodeAsync(get));

        var byRequest = await client.GetAsync("/v1/sessions/by-request/req_does_not_exist");
        Assert.Equal(HttpStatusCode.NotFound, byRequest.StatusCode);
        Assert.Equal("not_found", await HttpAssertions.ErrorCodeAsync(byRequest));

        var delete = await client.DeleteAsync("/v1/sessions/suz_does_not_exist");
        Assert.Equal(HttpStatusCode.NotFound, delete.StatusCode);
        Assert.Equal("not_found", await HttpAssertions.ErrorCodeAsync(delete));
    }

    [Fact]
    public async Task Sweeper_ExpiresSessionAtDeadline_RemovesPeer_AndPersistsExpiry()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var created = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), ttl: 3600);
        Assert.Single(factory.Driver.Peers);

        factory.TimeProvider.Advance(TimeSpan.FromSeconds(3599));
        var service = factory.Services.GetRequiredService<SessionService>();
        Assert.Equal(0, await service.ExpireDueSessionsAsync());
        Assert.Single(factory.Driver.Peers);

        factory.TimeProvider.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(1, await service.ExpireDueSessionsAsync());
        Assert.Empty(factory.Driver.Peers);

        var envelope = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/{created.Session.Id}"));
        Assert.Equal("expired", envelope.Session.Status);
        Assert.Null(envelope.Connection);

        var status = await HttpAssertions.ReadAsync<BackendStatusDto>(await client.GetAsync("/v1/status"));
        Assert.Equal(0, status.ActiveSessions);
    }

    [Fact]
    public async Task ReadingExpiredSession_LazilyExpiresAndRemovesPeer()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var created = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), ttl: 60);
        Assert.Single(factory.Driver.Peers);

        factory.TimeProvider.Advance(TimeSpan.FromSeconds(61));
        var rawResponse = await client.GetAsync($"/v1/sessions/{created.Session.Id}");
        var raw = await rawResponse.Content.ReadAsStringAsync();
        Assert.DoesNotContain("presharedKey", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(created.Connection!.PresharedKey, raw, StringComparison.Ordinal);
        var envelope = JsonSerializer.Deserialize<SessionEnvelopeDto>(raw, TestIds.Json)!;
        Assert.Equal("expired", envelope.Session.Status);
        Assert.Null(envelope.Connection);
        Assert.Empty(factory.Driver.Peers);
    }
}

public class BackendPersistenceAndFailureTests
{
    [Fact]
    public async Task Restart_ReconcilesPersistedSessions_ReinstallsActivePeers_AndExpiresOverdueOnes()
    {
        var dataDir = Path.Combine(Path.GetTempPath(), "suz-vpn-backend-tests", "restart-" + Guid.NewGuid().ToString("N"));
        var clock = new TestTimeProvider(DateTimeOffset.Parse("2026-01-10T08:00:00+00:00", CultureInfo.InvariantCulture));
        try
        {
            string activeKey;
            string activeSessionId;
            string expiredKey;
            string expiredPsk;

            using (var first = new BackendFactory(dataDirectory: dataDir, timeProvider: clock))
            using (var client = first.CreateAuthedClient())
            {
                activeKey = TestIds.NewPublicKey();
                expiredKey = TestIds.NewPublicKey();
                var active = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), activeKey, ttl: 21_600);
                activeSessionId = active.Session.Id;
                var expiring = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), expiredKey, ttl: 60);
                expiredPsk = expiring.Connection!.PresharedKey;
                Assert.Equal(2, first.Driver.Peers.Count);
                Assert.True(File.Exists(Path.Combine(dataDir, "state.json")));
            }

            // Simulate downtime past the short session's expiry, then start a fresh process on the same data directory.
            clock.Advance(TimeSpan.FromSeconds(61));

            using (var second = new BackendFactory(dataDirectory: dataDir, timeProvider: clock))
            using (var client = second.CreateAuthedClient())
            {
                // Bootstrap reconciles the data plane with persisted state.
                var peers = second.Driver.Peers;
                Assert.Single(peers);
                Assert.True(peers.ContainsKey(activeKey));
                Assert.False(peers.ContainsKey(expiredKey));

                var activeEnvelope = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/{activeSessionId}"));
                Assert.Equal("active", activeEnvelope.Session.Status);
                Assert.Equal("10.66.0.2/32", activeEnvelope.Connection!.ClientAddress);
                Assert.Equal(activeKey, activeEnvelope.Session.ClientPublicKey);

                var expiredEnvelope = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/by-request/{FindRequestId(second, expiredKey)}"));
                Assert.Equal("expired", expiredEnvelope.Session.Status);
                Assert.Null(expiredEnvelope.Connection);

                var status = await HttpAssertions.ReadAsync<BackendStatusDto>(await client.GetAsync("/v1/status"));
                Assert.Equal(1, status.ActiveSessions);

                // No secret may leak from persisted state through the API.
                var raw = await client.GetStringAsync("/v1/sessions");
                Assert.DoesNotContain(expiredPsk, raw, StringComparison.Ordinal);
                Assert.DoesNotContain("presharedKey", raw, StringComparison.OrdinalIgnoreCase);
            }

            var stateJson = await File.ReadAllTextAsync(Path.Combine(dataDir, "state.json"));
            Assert.Contains("\"expired\"", stateJson, StringComparison.Ordinal);
        }
        finally
        {
            BackendFactory.TryDeleteDirectory(dataDir);
        }
    }

    private static string FindRequestId(BackendFactory factory, string clientPublicKey)
    {
        // The driver does not store request ids; read the persisted store synchronously for the lookup.
        var store = new SessionStore(factory.DataDirectory);
        var records = store.LoadAsync().GetAwaiter().GetResult();
        return records.Single(r => r.ClientPublicKey == clientPublicKey).RequestId;
    }

    [Fact]
    public async Task DriverAddFailure_ReturnsDriverError_AndLeavesNoSessionBehind()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var driver = factory.Driver;
        var requestId = TestIds.NewRequestId();
        var publicKey = TestIds.NewPublicKey();
        driver.FailNextAdd = true;

        var failed = await client.PostAsJsonAsync("/v1/sessions", new CreateSessionRequestDto
        {
            RequestId = requestId,
            ClientPublicKey = publicKey,
            TtlSeconds = 600
        });
        Assert.Equal(HttpStatusCode.BadGateway, failed.StatusCode);
        Assert.Equal("driver_error", await HttpAssertions.ErrorCodeAsync(failed));
        Assert.Empty(driver.Peers);
        var listRaw = await client.GetStringAsync("/v1/sessions");
        Assert.DoesNotContain(requestId, listRaw, StringComparison.Ordinal);

        // The same request id can be retried after the transient data-plane failure.
        var retry = await HttpAssertions.CreateSessionAsync(client, requestId, publicKey, ttl: 600);
        Assert.Equal(requestId, retry.Session.RequestId);
        Assert.Single(driver.Peers);
    }

    [Fact]
    public async Task DriverRemoveFailure_DuringRevoke_KeepsSessionActiveForRetry()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        var driver = factory.Driver;
        var created = await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), ttl: 600);

        driver.FailRemoves = true;
        var failed = await client.DeleteAsync($"/v1/sessions/{created.Session.Id}");
        Assert.Equal(HttpStatusCode.BadGateway, failed.StatusCode);
        Assert.Equal("driver_error", await HttpAssertions.ErrorCodeAsync(failed));
        Assert.Single(driver.Peers);

        var stillActive = await HttpAssertions.ReadAsync<SessionEnvelopeDto>(await client.GetAsync($"/v1/sessions/{created.Session.Id}"));
        Assert.Equal("active", stillActive.Session.Status);
        Assert.NotNull(stillActive.Connection);

        driver.FailRemoves = false;
        var retry = await client.DeleteAsync($"/v1/sessions/{created.Session.Id}");
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Empty(driver.Peers);
    }

    [Fact]
    public async Task StateFile_ContainsNoApiToken()
    {
        using var factory = new BackendFactory();
        using var client = factory.CreateAuthedClient();
        await HttpAssertions.CreateSessionAsync(client, TestIds.NewRequestId(), TestIds.NewPublicKey(), ttl: 600);

        var statePath = Path.Combine(factory.DataDirectory, "state.json");
        var json = await File.ReadAllTextAsync(statePath);
        Assert.DoesNotContain(TestIds.Token, json, StringComparison.Ordinal);
        Assert.DoesNotContain("apiToken", json, StringComparison.OrdinalIgnoreCase);
        // The state file legitimately holds the per-session PSK so active peers can be restored after restart.
        Assert.Contains("presharedKey", json, StringComparison.OrdinalIgnoreCase);
    }
}

public class BackendOptionsValidationTests
{
    private sealed class FakeEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "SuzVpn.Backend";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static BackendOptions Valid(string driver = "memory") => new()
    {
        ApiToken = "token-0123456789-abcdefghijklmnop",
        Endpoint = "vpn.example.com:51820",
        ListenUrl = "http://127.0.0.1:8787",
        ExitIps = new[] { "203.0.113.10" },
        DataDir = Path.Combine(Path.GetTempPath(), "suz-vpn-unused"),
        WgInterface = "wg0",
        WanInterface = "eth0",
        TunnelSubnet = "10.66.0.0/24",
        TunnelNetwork = 0x0A420000,
        TunnelPrefixLength = 24,
        TunnelServerIp = 0x0A420001,
        TunnelFirstClientIp = 0x0A420002,
        TunnelLastClientIp = 0x0A4200FE,
        Dns = new[] { "1.1.1.1" },
        WgDriver = driver,
        MaxTtlSeconds = 21_600,
        MaxActiveSessions = 4,
        SweepIntervalSeconds = 5
    };

    [Theory]
    [InlineData("memory", "Production")]
    [InlineData("memory", "Staging")]
    public void MemoryDriver_IsRejectedOutsideTesting(string driver, string environment)
    {
        var options = Valid(driver);
        var ex = Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = environment }));
        Assert.Contains("memory", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MemoryDriver_IsAllowedInTesting()
    {
        Valid("memory").Validate(new FakeEnvironment { EnvironmentName = "Testing" });
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("replace-with-a-long-random-token-value")]
    public void WeakOrMissingApiToken_IsRejected(string token)
    {
        var options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.ApiToken))!.SetValue(options, token);
        var ex = Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));
        Assert.Contains("SUZ_API_TOKEN", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("vpn.example.com")] // no port
    [InlineData("vpn.example.com:0")]
    [InlineData("vpn example.com:51820")]
    [InlineData("vpn.example.com:51820\n")]
    public void InvalidEndpoint_IsRejected(string endpoint)
    {
        var options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.Endpoint))!.SetValue(options, endpoint);
        Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));
    }

    [Fact]
    public void EmptyOrInvalidExitIpPool_IsRejected()
    {
        var options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.ExitIps))!.SetValue(options, Array.Empty<string>());
        var ex = Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));
        Assert.Contains("SUZ_EXIT_IPS", ex.Message, StringComparison.Ordinal);

        options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.ExitIps))!.SetValue(options, new[] { "203.0.113.10", "203.0.113.10" });
        Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));

        options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.ExitIps))!.SetValue(options, new[] { "not-an-ip" });
        Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));
    }

    [Fact]
    public void CannotExceedHardSixHourTtl()
    {
        var options = Valid("memory");
        typeof(BackendOptions).GetProperty(nameof(BackendOptions.MaxTtlSeconds))!.SetValue(options, 21_601);
        var ex = Assert.Throws<InvalidOperationException>(() => options.Validate(new FakeEnvironment { EnvironmentName = "Testing" }));
        Assert.Contains("SUZ_MAX_TTL_SECONDS", ex.Message, StringComparison.Ordinal);
    }
}
