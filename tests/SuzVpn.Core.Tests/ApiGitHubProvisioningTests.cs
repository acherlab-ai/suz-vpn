using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SuzVpn.Core.Api;
using SuzVpn.Core.Crypto;
using SuzVpn.Core.GitHub;
using SuzVpn.Core.Models;
using SuzVpn.Core.Provisioning;
using Xunit;

namespace SuzVpn.Core.Tests;

internal static class TestData
{
    public const string DefaultRequestId = "req_test_0001";
    public const string DefaultClientPublicKey = "pk";

    public static SessionEnvelope ValidEnvelope(
        string requestId = DefaultRequestId,
        string clientPublicKey = DefaultClientPublicKey,
        string exitIp = "203.0.113.10",
        string sessionId = "suz_2612261200_abcdef12")
    {
        return new SessionEnvelope
        {
            Session = new SessionInfo
            {
                Id = sessionId,
                RequestId = requestId,
                Status = SessionStatuses.Active,
                CreatedAt = DateTimeOffset.UtcNow.AddSeconds(-5),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(6),
                TtlSeconds = 21600,
                ExitIp = exitIp,
                Label = "test",
                ClientPublicKey = clientPublicKey
            },
            Connection = new WireGuardConnectionInfo
            {
                Protocol = "wireguard",
                Endpoint = "vpn.example.com:51820",
                ServerPublicKey = Convert.ToBase64String(Enumerable.Repeat((byte)11, 32).ToArray()),
                ClientAddress = "10.66.0.2/32",
                AllowedIps = new List<string> { "0.0.0.0/1", "128.0.0.0/1" },
                Dns = new List<string> { "1.1.1.1", "1.0.0.1" },
                PresharedKey = Convert.ToBase64String(Enumerable.Repeat((byte)12, 32).ToArray()),
                Mtu = 1420,
                PersistentKeepalive = 25
            },
            ServerTime = DateTimeOffset.UtcNow
        };
    }
}

internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;
    public List<HttpRequestMessage> Requests { get; } = new();

    public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
    {
        _handler = handler;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        return Task.FromResult(_handler(request));
    }

    public static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK)
    {
        return new HttpResponseMessage(status)
        {
            Content = new StringContent(JsonSerializer.Serialize(value, new JsonSerializerOptions(JsonSerializerDefaults.Web)), Encoding.UTF8, "application/json")
        };
    }
}

public class SessionApiClientTests
{
    private const string Token = "unit-test-api-token-not-a-real-secret-1234567890";

    [Fact]
    public async Task CreateSession_SendsBearerTokenAndParsesEnvelope()
    {
        var envelope = TestData.ValidEnvelope();
        string? seenAuth = null;
        string? seenPath = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            seenAuth = request.Headers.Authorization?.ToString();
            seenPath = request.RequestUri?.AbsolutePath;
            return StubHttpMessageHandler.Json(envelope, HttpStatusCode.Created);
        });

        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        var result = await client.CreateSessionAsync(new CreateSessionRequest
        {
            RequestId = envelope.Session.RequestId,
            ClientPublicKey = envelope.Session.ClientPublicKey ?? string.Empty,
            TtlSeconds = 21600,
            Label = "unit"
        });

        Assert.Equal("Bearer " + Token, seenAuth);
        Assert.Equal("/v1/sessions", seenPath);
        Assert.Equal("suz_2612261200_abcdef12", result.Session.Id);
        Assert.Equal("203.0.113.10", result.Session.ExitIp);
        Assert.Equal(2, result.Connection!.AllowedIps.Count);
    }

    [Fact]
    public async Task CreateSession_MapsNoAlternateExitConflict()
    {
        var handler = new StubHttpMessageHandler(_ => StubHttpMessageHandler.Json(new
        {
            error = new { code = "no_alternate_exit", message = "No alternate exit IP is available." }
        }, HttpStatusCode.Conflict));

        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        var ex = await Assert.ThrowsAsync<ApiException>(() => client.CreateSessionAsync(new CreateSessionRequest { ClientPublicKey = "x" }));
        Assert.Equal(409, ex.StatusCode);
        Assert.Equal("no_alternate_exit", ex.Code);
        Assert.Contains("IP thoát", ex.UserMessage);
        Assert.DoesNotContain(Token, ex.ToString());
    }

    [Fact]
    public async Task TryGetByRequest_ReturnsNullOn404_AndThrowsOn401()
    {
        var handler = new StubHttpMessageHandler(request =>
            request.RequestUri!.AbsolutePath.Contains("missing")
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : StubHttpMessageHandler.Json(new { error = new { code = "unauthorized", message = "bad token" } }, HttpStatusCode.Unauthorized));

        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        Assert.Null(await client.TryGetByRequestAsync("missing-request"));
        var ex = await Assert.ThrowsAsync<ApiException>(() => client.TryGetByRequestAsync("unauthorized-request"));
        Assert.True(ex.IsUnauthorized);
        Assert.DoesNotContain(Token, ex.UserMessage);
    }

    [Fact]
    public async Task Revoke_AcceptsNotFoundIdempotently()
    {
        var calls = 0;
        var handler = new StubHttpMessageHandler(_ =>
        {
            calls++;
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });
        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        await client.RevokeSessionAsync("suz_abc");

        var notFoundHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var client2 = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(notFoundHandler));
        await client2.RevokeSessionAsync("suz_missing");
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Constructor_RejectsPlainHttpRemoteAndEmptyToken()
    {
        Assert.Throws<ArgumentException>(() => new SessionApiClient("http://vpn.example.com", Token));
        Assert.Throws<ArgumentException>(() => new SessionApiClient("https://vpn.example.com", ""));
        Assert.Throws<ArgumentException>(() => new SessionApiClient("ftp://vpn.example.com", Token));
        using var local = new SessionApiClient("http://127.0.0.1:8787", Token);
    }

    [Fact]
    public async Task NonJsonErrorBody_DoesNotLeakRawBodyIntoException()
    {
        // Built at runtime so the repository never contains a literal token-shaped string.
        var fakeToken = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789";
        var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.BadGateway)
        {
            Content = new StringContent($"<html>secret upstream stack trace {fakeToken}</html>", Encoding.UTF8, "text/html")
        });
        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        var ex = await Assert.ThrowsAsync<ApiException>(() => client.GetStatusAsync());
        Assert.Equal(502, ex.StatusCode);
        Assert.DoesNotContain("secret upstream", ex.ToString());
        Assert.DoesNotContain("ghp_", ex.ToString());
    }

    [Fact]
    public async Task NetworkFailure_IsWrappedWithoutToken()
    {
        var handler = new ThrowingHandler();
        using var client = new SessionApiClient("https://vpn.example.com", Token, new HttpClient(handler));
        var ex = await Assert.ThrowsAsync<NetworkRequestException>(() => client.GetStatusAsync());
        Assert.Contains("Không kết nối được", ex.UserMessage);
        Assert.DoesNotContain(Token, ex.ToString());
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new HttpRequestException("connection refused");
    }
}

public class GitHubActionsClientTests
{
    // Split literal keeps token scanners from flagging this obvious unit-test dummy.
    private const string Token = "github_pat_" + "unit_test_not_a_real_token_1234567890";

    private static GitHubClientOptions Options() => new()
    {
        Owner = "acherlab-ai",
        Repo = "suz-vpn",
        WorkflowFile = "vpn-session.yml",
        Ref = "main",
        ApiBaseUrl = "https://api.github.com"
    };

    [Fact]
    public async Task Dispatch_PostsInputsToWorkflowDispatchEndpoint()
    {
        string? body = null;
        string? path = null;
        string? auth = null;
        string? apiVersion = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            path = request.RequestUri?.AbsolutePath;
            auth = request.Headers.Authorization?.ToString();
            apiVersion = request.Headers.TryGetValues("X-GitHub-Api-Version", out var v) ? v.FirstOrDefault() : null;
            body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });

        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));
        await client.DispatchAsync(new GitHubDispatchInputs
        {
            RequestId = "req_test_0001",
            ClientPublicKey = "pub-key",
            SealPublicKey = "seal-pub-key",
            TtlSeconds = 3600,
            ExcludeExitIp = "203.0.113.10",
            Label = "label"
        });

        Assert.Equal("/repos/acherlab-ai/suz-vpn/actions/workflows/vpn-session.yml/dispatches", path);
        Assert.Equal("Bearer " + Token, auth);
        Assert.Equal("2022-11-28", apiVersion);
        using var doc = JsonDocument.Parse(body!);
        Assert.Equal("main", doc.RootElement.GetProperty("ref").GetString());
        var inputs = doc.RootElement.GetProperty("inputs");
        Assert.Equal("create", inputs.GetProperty("action").GetString());
        Assert.Equal("req_test_0001", inputs.GetProperty("request_id").GetString());
        Assert.Equal("pub-key", inputs.GetProperty("client_public_key").GetString());
        Assert.Equal("seal-pub-key", inputs.GetProperty("seal_public_key").GetString());
        Assert.Equal("3600", inputs.GetProperty("ttl_seconds").GetString());
        Assert.Equal("203.0.113.10", inputs.GetProperty("exclude_exit_ip").GetString());
    }

    [Fact]
    public async Task Dispatch_RevokePayload_DoesNotRequireCreateKeys()
    {
        string? body = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            body = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });

        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));
        await client.DispatchAsync(new GitHubDispatchInputs
        {
            Action = "revoke",
            RequestId = "req_revoke_0001",
            SessionId = "suz_2612261200_abcdef12"
        });

        using var doc = JsonDocument.Parse(body!);
        var inputs = doc.RootElement.GetProperty("inputs");
        Assert.Equal("revoke", inputs.GetProperty("action").GetString());
        Assert.Equal("suz_2612261200_abcdef12", inputs.GetProperty("session_id").GetString());
        Assert.Equal(string.Empty, inputs.GetProperty("seal_public_key").GetString());
    }

    [Fact]
    public async Task FindArtifactAndDownload_ExtractsSealedJsonFromZip()
    {
        var zipBytes = BuildZip(("sealed.json", Encoding.UTF8.GetBytes("{\"v\":1,\"alg\":\"x\"}")));
        string? listPath = null;
        string? listQuery = null;
        string? downloadPath = null;
        string? downloadAuth = null;
        var handler = new StubHttpMessageHandler(request =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/artifacts", StringComparison.Ordinal))
            {
                listPath = path;
                listQuery = request.RequestUri.Query;
                return StubHttpMessageHandler.Json(new
                {
                    total_count = 1,
                    artifacts = new object[]
                    {
                        new { id = 700, name = "suz-session-req_test_0001", size_in_bytes = zipBytes.Length, expired = false, created_at = DateTimeOffset.UtcNow }
                    }
                });
            }

            if (path.EndsWith("/actions/artifacts/700/zip", StringComparison.Ordinal))
            {
                downloadPath = path;
                downloadAuth = request.Headers.Authorization?.ToString();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(zipBytes)
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));
        var artifact = await client.FindArtifactAsync(501, "suz-session-req_test_0001");
        Assert.NotNull(artifact);
        Assert.Equal(700, artifact!.Id);
        Assert.Equal("/repos/acherlab-ai/suz-vpn/actions/runs/501/artifacts", listPath);
        Assert.Equal("?per_page=100", listQuery);

        var sealedJson = await client.DownloadArtifactFileAsync(artifact.Id, "sealed.json");
        Assert.Equal("{\"v\":1,\"alg\":\"x\"}", Encoding.UTF8.GetString(sealedJson));
        Assert.Equal("/repos/acherlab-ai/suz-vpn/actions/artifacts/700/zip", downloadPath);
        Assert.Equal("Bearer " + Token, downloadAuth);
    }

    [Fact]
    public async Task FindArtifact_IgnoresExpiredAndOtherNames()
    {
        var handler = new StubHttpMessageHandler(_ => StubHttpMessageHandler.Json(new
        {
            total_count = 3,
            artifacts = new object[]
            {
                new { id = 1, name = "suz-session-req_test_0001", size_in_bytes = 10, expired = true, created_at = DateTimeOffset.UtcNow },
                new { id = 2, name = "suz-session-req_other_0001", size_in_bytes = 10, expired = false, created_at = DateTimeOffset.UtcNow },
                new { id = 3, name = "other", size_in_bytes = 10, expired = false, created_at = DateTimeOffset.UtcNow }
            }
        }));

        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));
        Assert.Null(await client.FindArtifactAsync(501, "suz-session-req_test_0001"));
    }

    [Fact]
    public async Task DownloadArtifact_RejectsMissingEntryInvalidZipAndOversizePayload()
    {
        using (var client = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ => ZipResponse(BuildZip(("other.json", Encoding.UTF8.GetBytes("{}"))))))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => client.DownloadArtifactFileAsync(700, "sealed.json"));
            Assert.Equal("artifact_invalid", ex.Code);
        }

        using (var client = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ =>
               {
                   var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes("not a zip")) };
                   return r;
               }))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => client.DownloadArtifactFileAsync(700, "sealed.json"));
            Assert.Equal("artifact_invalid", ex.Code);
        }

        var largeZip = BuildZip(("sealed.json", new byte[4096]));
        using (var client = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ => ZipResponse(largeZip)))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => client.DownloadArtifactFileAsync(700, "sealed.json", maxBytes: 2048));
            Assert.Equal("artifact_too_large", ex.Code);
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "find-artifacts", "not_found")]
    [InlineData(HttpStatusCode.Gone, "find-artifacts", "expired")]
    [InlineData(HttpStatusCode.NotFound, "download-artifact", "not_found")]
    [InlineData(HttpStatusCode.Gone, "download-artifact", "expired")]
    public async Task ArtifactErrors_AreMappedForNotFoundAndExpired(HttpStatusCode status, string operation, string expectedCode)
    {
        var handler = new StubHttpMessageHandler(_ => StubHttpMessageHandler.Json(new { message = "artifact unavailable" }, status));
        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));

        var ex = operation == "find-artifacts"
            ? await Assert.ThrowsAsync<GitHubActionsException>(() => client.FindArtifactAsync(501, "suz-session-req_test_0001"))
            : await Assert.ThrowsAsync<GitHubActionsException>(() => client.DownloadArtifactFileAsync(700, "sealed.json"));
        Assert.Equal(expectedCode, ex.Code);
        Assert.Contains("artifact", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Token, ex.ToString());
    }

    [Fact]
    public async Task FindRun_MatchesRequestIdInDisplayTitle()
    {
        var handler = new StubHttpMessageHandler(_ => StubHttpMessageHandler.Json(new
        {
            workflow_runs = new object[]
            {
                new { id = 100, status = "completed", conclusion = "success", display_title = "SUZ VPN · create · req_other", name = "SUZ VPN", html_url = "https://github.com/x/y/actions/runs/100", created_at = DateTimeOffset.UtcNow.AddMinutes(-5) },
                new { id = 101, status = "in_progress", conclusion = (string?)null, display_title = "SUZ VPN · create · req_test_0001", name = "SUZ VPN", html_url = "https://github.com/x/y/actions/runs/101", created_at = DateTimeOffset.UtcNow.AddMinutes(-1) }
            }
        }));

        using var client = new GitHubActionsClient(Options(), Token, new HttpClient(handler));
        var run = await client.FindRunForRequestAsync("req_test_0001");
        Assert.NotNull(run);
        Assert.Equal(101, run!.Id);
        Assert.Equal("SUZ VPN · create · req_test_0001", run.DisplayTitle);
        Assert.Equal("in_progress", run.Status);
    }

    [Theory]
    [InlineData("queued", null, "Queued")]
    [InlineData("waiting", null, "Queued")]
    [InlineData("pending", null, "Queued")]
    [InlineData("requested", null, "Queued")]
    [InlineData("in_progress", null, "In Progress")]
    [InlineData("completed", "success", "Completed")]
    [InlineData("completed", "failure", "Failed")]
    [InlineData("completed", "cancelled", "Failed")]
    [InlineData("completed", "timed_out", "Failed")]
    [InlineData("completed", null, "Failed")]
    public void RunStateMapping_MatchesRequiredStates(string status, string? conclusion, string expected)
    {
        Assert.Equal(expected, GitHubRunStates.Map(status, conclusion));
    }

    [Fact]
    public async Task ErrorMapping_401_403RateLimit_422()
    {
        using (var c401 = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized)))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => c401.GetRunAsync(1));
            Assert.Contains("token", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Token, ex.ToString());
        }

        using (var c403Secondary = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ =>
               {
                   var r = new HttpResponseMessage(HttpStatusCode.Forbidden)
                   {
                       Content = new StringContent("{\"message\":\"You have exceeded a secondary rate limit. Please wait a few minutes before you try again.\"}", Encoding.UTF8, "application/json")
                   };
                   r.Headers.Add("x-ratelimit-remaining", "4999");
                   return r;
               }))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => c403Secondary.GetRunAsync(1));
            Assert.Equal("rate_limited", ex.Code);
            Assert.Equal(403, ex.StatusCode);
        }

        using (var c429 = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ => new HttpResponseMessage((HttpStatusCode)429)))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => c429.GetRunAsync(1));
            Assert.Equal("rate_limited", ex.Code);
        }

        using (var c403 = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ =>
               {
                   var r = new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("{\"message\":\"API rate limit exceeded\"}", Encoding.UTF8, "application/json") };
                   r.Headers.Add("x-ratelimit-remaining", "0");
                   return r;
               }))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => c403.DispatchAsync(new GitHubDispatchInputs { RequestId = "req_test_0001", ClientPublicKey = "k" }));
            Assert.Contains("giới hạn", ex.UserMessage);
        }

        using (var c422 = new GitHubActionsClient(Options(), Token, new HttpClient(new StubHttpMessageHandler(_ =>
               {
                   var r = new HttpResponseMessage(HttpStatusCode.UnprocessableEntity) { Content = new StringContent("{\"message\":\"Workflow does not have workflow_dispatch trigger\"}", Encoding.UTF8, "application/json") };
                   return r;
               }))))
        {
            var ex = await Assert.ThrowsAsync<GitHubActionsException>(() => c422.DispatchAsync(new GitHubDispatchInputs { RequestId = "req_test_0001", ClientPublicKey = "k" }));
            Assert.Contains("workflow_dispatch", ex.UserMessage);
            Assert.DoesNotContain(Token, ex.UserMessage);
        }
    }

    private static HttpResponseMessage ZipResponse(byte[] zipBytes) => new(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(zipBytes)
    };

    private static byte[] BuildZip(params (string Name, byte[] Data)[] entries)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in entries)
            {
                var entry = archive.CreateEntry(name);
                using var entryStream = entry.Open();
                entryStream.Write(data, 0, data.Length);
            }
        }

        return stream.ToArray();
    }
}

public class SessionProvisioningServiceTests
{
    private const string RequestId = TestData.DefaultRequestId;
    private const string ClientPublicKey = TestData.DefaultClientPublicKey;

    private sealed class FakeApi : ISessionApiClient
    {
        public SessionEnvelope? CreateResult { get; set; }
        public Exception? CreateError { get; set; }
        public int CreateCalls { get; private set; }

        public Task<BackendStatus> GetStatusAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionEnvelope?> TryGetByRequestAsync(string requestId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionEnvelope> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task RevokeSessionAsync(string sessionId, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<SessionEnvelope> CreateSessionAsync(CreateSessionRequest request, CancellationToken cancellationToken = default)
        {
            CreateCalls++;
            if (CreateError is not null)
            {
                throw CreateError;
            }

            return Task.FromResult(CreateResult ?? throw new InvalidOperationException("No create result configured."));
        }
    }

    private sealed class FakeGitHub : IGitHubActionsClient
    {
        public int DispatchCalls { get; private set; }
        public GitHubDispatchInputs? LastDispatch { get; private set; }
        public Queue<string?> RunIds { get; } = new();
        public Dictionary<long, Queue<GitHubRunInfo>> Runs { get; } = new();
        public Dictionary<string, GitHubArtifactInfo> Artifacts { get; } = new(StringComparer.Ordinal);
        public Dictionary<long, byte[]> ArtifactFiles { get; } = new();
        public int ArtifactAvailableAfterPolls { get; set; }
        public int Polls { get; private set; }
        public int ArtifactListCalls { get; private set; }
        public int ArtifactDownloadCalls { get; private set; }
        public string? LastArtifactFileName { get; private set; }
        public bool HasRun { get; set; } = true;
        public Exception? DispatchError { get; set; }
        public Exception? DownloadError { get; set; }

        public Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default)
        {
            DispatchCalls++;
            LastDispatch = inputs;
            if (DispatchError is not null)
            {
                throw DispatchError;
            }

            return Task.CompletedTask;
        }

        public Task<GitHubRunInfo?> FindRunForRequestAsync(string requestId, CancellationToken cancellationToken = default)
        {
            if (!HasRun)
            {
                return Task.FromResult<GitHubRunInfo?>(null);
            }

            var id = RunIds.Count > 0 && long.TryParse(RunIds.Dequeue(), out var parsed) ? parsed : 501;
            return Task.FromResult<GitHubRunInfo?>(new GitHubRunInfo { Id = id, Status = "queued", DisplayTitle = "SUZ VPN · create · " + requestId, CreatedAt = DateTimeOffset.UtcNow });
        }

        public Task<GitHubRunInfo> GetRunAsync(long runId, CancellationToken cancellationToken = default)
        {
            Polls++;
            if (!Runs.TryGetValue(runId, out var queue) || queue.Count == 0)
            {
                return Task.FromResult(new GitHubRunInfo { Id = runId, Status = "queued", CreatedAt = DateTimeOffset.UtcNow });
            }

            var next = queue.Count > 1 ? queue.Dequeue() : queue.Peek();
            return Task.FromResult(next);
        }

        public Task<GitHubArtifactInfo?> FindArtifactAsync(long runId, string artifactName, CancellationToken cancellationToken = default)
        {
            ArtifactListCalls++;
            if (Polls < ArtifactAvailableAfterPolls)
            {
                return Task.FromResult<GitHubArtifactInfo?>(null);
            }

            return Task.FromResult(Artifacts.TryGetValue(artifactName, out var artifact) ? artifact : null);
        }

        public Task<byte[]> DownloadArtifactFileAsync(long artifactId, string fileName, long maxBytes = 262_144, CancellationToken cancellationToken = default)
        {
            ArtifactDownloadCalls++;
            LastArtifactFileName = fileName;
            if (DownloadError is not null)
            {
                throw DownloadError;
            }

            if (!ArtifactFiles.TryGetValue(artifactId, out var bytes))
            {
                throw new GitHubActionsException(404, "not_found", "Không tìm thấy artifact phiên trên GitHub (có thể đã hết hạn hoặc bị xóa).");
            }

            return Task.FromResult(bytes);
        }

        public void RegisterArtifact(byte[] sealedJson, long artifactId = 700)
        {
            Artifacts["suz-session-" + RequestId] = new GitHubArtifactInfo
            {
                Id = artifactId,
                Name = "suz-session-" + RequestId,
                SizeInBytes = sealedJson.Length,
                Expired = false,
                CreatedAt = DateTimeOffset.UtcNow
            };
            ArtifactFiles[artifactId] = sealedJson;
        }

        public static GitHubRunInfo Run(string status, string? conclusion = null) => new()
        {
            Id = 501,
            Status = status,
            Conclusion = conclusion,
            DisplayTitle = "SUZ VPN · create · " + RequestId,
            CreatedAt = DateTimeOffset.UtcNow
        };
    }

    private static SessionProvisioningService CreateDirect(FakeApi api) =>
        new(api, null, ApiModes.Direct, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1));

    private static SessionProvisioningService CreateGitHub(FakeGitHub github, TimeSpan? timeout = null, TimeSpan? artifactGrace = null) =>
        new(null, github, ApiModes.GitHub, timeout ?? TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask, artifactGrace: artifactGrace);

    private static ProvisionRequest GithubRequest(byte[] sealPrivateKey) => new()
    {
        RequestId = RequestId,
        ClientPublicKey = ClientPublicKey,
        TtlSeconds = 21600,
        SealPrivateKey = sealPrivateKey
    };

    private static byte[] SealArtifact(SessionEnvelope envelope, string sealPublicKey, string requestId = RequestId)
    {
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(EnvelopeSealer.Seal(plaintext, sealPublicKey, requestId), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] TamperCiphertext(byte[] sealedJson)
    {
        var sealedEnvelope = JsonSerializer.Deserialize<SealedEnvelope>(sealedJson)!;
        var cipher = Convert.FromBase64String(sealedEnvelope.Ciphertext);
        cipher[0] ^= 0x01;
        sealedEnvelope.Ciphertext = Convert.ToBase64String(cipher);
        return JsonSerializer.SerializeToUtf8Bytes(sealedEnvelope);
    }

    [Fact]
    public async Task Direct_CreatesAndValidatesSession()
    {
        var api = new FakeApi { CreateResult = TestData.ValidEnvelope(RequestId, ClientPublicKey) };
        var service = CreateDirect(api);
        var progress = new List<ProvisionProgress>();
        var result = await service.ProvisionAsync(new ProvisionRequest { RequestId = RequestId, ClientPublicKey = ClientPublicKey, TtlSeconds = 21600 }, new SyncProgress(progress));
        Assert.Equal("direct", result.Transport);
        Assert.Equal("suz_2612261200_abcdef12", result.Envelope.Session.Id);
        Assert.Contains(progress, p => p.JobStatus == "Completed");
        Assert.Equal(1, api.CreateCalls);
    }

    [Fact]
    public async Task Direct_MapsApiErrorsToProvisioningException()
    {
        var api = new FakeApi { CreateError = new ApiException(409, "no_alternate_exit", "no", ApiException.UserMessageFor("no_alternate_exit", 409)) };
        var service = CreateDirect(api);
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = RequestId, ClientPublicKey = ClientPublicKey }));
        Assert.Contains("IP thoát", ex.UserMessage);
        Assert.Equal("Failed", ex.JobStatus);
    }

    [Fact]
    public async Task Direct_RejectsEnvelopeWithLiteralZeroAllowedIp()
    {
        var envelope = TestData.ValidEnvelope(RequestId, ClientPublicKey);
        envelope.Connection!.AllowedIps = new List<string> { "0.0.0.0/0" };
        var service = CreateDirect(new FakeApi { CreateResult = envelope });
        await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = RequestId, ClientPublicKey = ClientPublicKey }));
    }

    [Fact]
    public async Task Direct_RejectsEnvelopeThatDoesNotMatchRequestOrClientKey()
    {
        var wrongRequest = TestData.ValidEnvelope("req_someone_else", ClientPublicKey);
        var service = CreateDirect(new FakeApi { CreateResult = wrongRequest });
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = RequestId, ClientPublicKey = ClientPublicKey }));
        Assert.Contains("không khớp", ex.UserMessage);

        var wrongKey = TestData.ValidEnvelope(RequestId, "other-client-key");
        service = CreateDirect(new FakeApi { CreateResult = wrongKey });
        var ex2 = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = RequestId, ClientPublicKey = ClientPublicKey }));
        Assert.Contains("không khớp", ex2.UserMessage);
    }

    [Fact]
    public async Task GitHub_PollsQueuedInProgressCompleted_ThenDecryptsSealedArtifact()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var sealPublicKey = EnvelopeSealer.EncodePublicKey(sealPrivateKey);
        var envelope = TestData.ValidEnvelope(RequestId, ClientPublicKey);
        var artifact = SealArtifact(envelope, sealPublicKey);
        Assert.DoesNotContain(envelope.Connection!.PresharedKey, Encoding.UTF8.GetString(artifact));
        Assert.DoesNotContain("presharedKey", Encoding.UTF8.GetString(artifact), StringComparison.OrdinalIgnoreCase);

        var github = new FakeGitHub { ArtifactAvailableAfterPolls = 2 };
        github.Runs[501] = new Queue<GitHubRunInfo>(new[]
        {
            FakeGitHub.Run("in_progress"),
            FakeGitHub.Run("completed", "success")
        });
        github.RegisterArtifact(artifact);

        var service = CreateGitHub(github);
        var progress = new List<ProvisionProgress>();
        var result = await service.ProvisionAsync(GithubRequest(sealPrivateKey), new SyncProgress(progress));

        Assert.Equal("github", result.Transport);
        Assert.Equal("Completed", result.JobStatus);
        Assert.Equal(1, github.DispatchCalls);
        Assert.NotNull(github.LastDispatch);
        Assert.Equal("create", github.LastDispatch!.Action);
        Assert.Equal(RequestId, github.LastDispatch.RequestId);
        Assert.Equal(ClientPublicKey, github.LastDispatch.ClientPublicKey);
        Assert.Equal(sealPublicKey, github.LastDispatch.SealPublicKey);
        Assert.Equal("sealed.json", github.LastArtifactFileName);
        Assert.True(github.ArtifactListCalls >= 3);
        Assert.Equal(1, github.ArtifactDownloadCalls);
        Assert.Equal("suz_2612261200_abcdef12", result.Envelope.Session.Id);
        Assert.Equal("203.0.113.10", result.Envelope.Session.ExitIp);
        Assert.Equal(envelope.Connection.PresharedKey, result.Envelope.Connection!.PresharedKey);

        Assert.Contains(progress, p => p.JobStatus == "Queued");
        Assert.Contains(progress, p => p.JobStatus == "In Progress");
        Assert.Contains(progress, p => p.JobStatus == "Completed");
        Assert.Contains(progress, p => p.Phase == "done");
        var allProgress = string.Join("\n", progress.Select(p => p.Message));
        Assert.DoesNotContain(envelope.Connection.PresharedKey, allProgress);
        Assert.DoesNotContain(envelope.Connection.PresharedKey, string.Join("\n", result.Timeline));
    }

    [Fact]
    public async Task GitHub_FailedWorkflow_ThrowsAndDoesNotReturnSession()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "failure") });
        var service = CreateGitHub(github, timeout: TimeSpan.FromSeconds(2));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("thất bại", ex.UserMessage);
        Assert.Equal(0, github.ArtifactDownloadCalls);
    }

    [Fact]
    public async Task GitHub_DispatchFailure_IsReportedWithoutLeakingToken()
    {
        var github = new FakeGitHub { DispatchError = new GitHubActionsException(401, "unauthorized", "GitHub token không hợp lệ hoặc đã hết hạn.") };
        var service = CreateGitHub(github, timeout: TimeSpan.FromSeconds(2));
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(X25519.GeneratePrivateKey())));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("token", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GitHub_Timeout_WhenQueuedForever()
    {
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("queued") });
        var service = new SessionProvisioningService(null, github, ApiModes.GitHub, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(5));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(X25519.GeneratePrivateKey())));
        Assert.Equal("Queued", ex.JobStatus);
        Assert.Contains("xếp hàng", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_Timeout_WhenRunNeverAppears()
    {
        var github = new FakeGitHub { HasRun = false };
        var service = new SessionProvisioningService(null, github, ApiModes.GitHub, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(5));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(X25519.GeneratePrivateKey())));
        Assert.Equal("Queued", ex.JobStatus);
        Assert.Contains("xếp hàng", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_InProgressForever_TimesOutWithoutArtifact()
    {
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("in_progress") });
        var service = new SessionProvisioningService(null, github, ApiModes.GitHub, TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(2));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(X25519.GeneratePrivateKey())));
        Assert.Equal("In Progress", ex.JobStatus);
        Assert.Contains("Hết thời gian chờ", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_CompletedWithoutArtifact_ThrowsClearErrorAfterGrace()
    {
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        var service = CreateGitHub(github, timeout: TimeSpan.FromSeconds(2), artifactGrace: TimeSpan.FromMilliseconds(5));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(X25519.GeneratePrivateKey())));
        Assert.Equal("Completed", ex.JobStatus);
        Assert.Contains("artifact", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("vpn-session.yml", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_MissingSealPrivateKey_FailsBeforeDispatch()
    {
        var github = new FakeGitHub();
        var service = CreateGitHub(github);
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest
        {
            RequestId = RequestId,
            ClientPublicKey = ClientPublicKey
        }));
        Assert.Contains("khóa tạm", ex.UserMessage);
        Assert.Equal(0, github.DispatchCalls);
    }

    [Fact]
    public async Task GitHub_TamperedArtifact_FailsClosedWithoutLeakingEnvelope()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var envelope = TestData.ValidEnvelope(RequestId, ClientPublicKey);
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(TamperCiphertext(SealArtifact(envelope, EnvelopeSealer.EncodePublicKey(sealPrivateKey))));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Equal("Completed", ex.JobStatus);
        Assert.Contains("Không giải mã được", ex.UserMessage);
        Assert.DoesNotContain(envelope.Connection!.PresharedKey, ex.ToString());
        Assert.NotNull(ex.InnerException);
        Assert.IsType<SealedEnvelopeException>(ex.InnerException);
    }

    [Fact]
    public async Task GitHub_ArtifactSealedToDifferentKey_FailsClosed()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var otherPublicKey = EnvelopeSealer.EncodePublicKey(X25519.GeneratePrivateKey());
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(SealArtifact(TestData.ValidEnvelope(RequestId, ClientPublicKey), otherPublicKey));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Contains("Không giải mã được", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_ArtifactSealedForDifferentRequest_FailsClosed()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var sealPublicKey = EnvelopeSealer.EncodePublicKey(sealPrivateKey);
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(SealArtifact(TestData.ValidEnvelope("req_someone_else", ClientPublicKey), sealPublicKey, requestId: "req_someone_else"));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Contains("Không giải mã được", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_ArtifactClientKeyMismatch_IsRejectedAfterDecrypt()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var sealPublicKey = EnvelopeSealer.EncodePublicKey(sealPrivateKey);
        var wrongClientEnvelope = TestData.ValidEnvelope(RequestId, "another-client-key");
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(SealArtifact(wrongClientEnvelope, sealPublicKey));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Contains("không khớp", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_ArtifactMalformedJson_FailsClosed()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(Encoding.UTF8.GetBytes("{not json"));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Contains("không đúng định dạng", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_ArtifactDownloadForbidden_IsReportedWithoutContinuing()
    {
        var sealPrivateKey = X25519.GeneratePrivateKey();
        var github = new FakeGitHub
        {
            DownloadError = new GitHubActionsException(403, "forbidden", "GitHub token không có quyền với repository hoặc workflow này.")
        };
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "success") });
        github.RegisterArtifact(SealArtifact(TestData.ValidEnvelope(RequestId, ClientPublicKey), EnvelopeSealer.EncodePublicKey(sealPrivateKey)));
        var service = CreateGitHub(github);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(GithubRequest(sealPrivateKey)));
        Assert.Contains("quyền", ex.UserMessage);
    }

    [Fact]
    public void ValidateEnvelope_UsesBackendServerTime_NotTheLocalClock()
    {
        // Server clock and local clock are deliberately far apart: a fresh session must be accepted based on server time.
        var envelope = TestData.ValidEnvelope(RequestId, ClientPublicKey);
        envelope.ServerTime = new DateTimeOffset(2020, 1, 1, 8, 0, 0, TimeSpan.Zero);
        envelope.Session.CreatedAt = envelope.ServerTime;
        envelope.Session.ExpiresAt = envelope.ServerTime.AddHours(6);
        SessionProvisioningService.ValidateEnvelope(envelope);

        envelope.ServerTime = envelope.Session.ExpiresAt;
        var ex = Assert.Throws<ProvisioningException>(() => SessionProvisioningService.ValidateEnvelope(envelope));
        Assert.Contains("hết hạn", ex.UserMessage);
    }

    private sealed class SyncProgress : IProgress<ProvisionProgress>
    {
        private readonly List<ProvisionProgress> _list;
        public SyncProgress(List<ProvisionProgress> list) => _list = list;
        public void Report(ProvisionProgress value) => _list.Add(value);
    }
}
