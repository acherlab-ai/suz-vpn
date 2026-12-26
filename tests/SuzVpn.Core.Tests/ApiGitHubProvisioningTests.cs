using System.Net;
using System.Net.Http.Json;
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
    public static SessionEnvelope ValidEnvelope(string sessionId = "suz_2612261200_abcdef12", string requestId = "req_test_0001", string exitIp = "203.0.113.10")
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
                ClientPublicKey = WireGuardKeys.GenerateKeyPair().PublicKey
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
            RequestId = "req_test_0001",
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
        Assert.Equal("3600", inputs.GetProperty("ttl_seconds").GetString());
        Assert.Equal("203.0.113.10", inputs.GetProperty("exclude_exit_ip").GetString());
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
}

public class SessionProvisioningServiceTests
{
    private sealed class FakeApi : ISessionApiClient
    {
        public Func<string, SessionEnvelope?> ByRequest { get; set; } = _ => null;
        public SessionEnvelope? CreateResult { get; set; }
        public Exception? CreateError { get; set; }
        public int CreateCalls { get; private set; }

        public Task<BackendStatus> GetStatusAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionEnvelope?> TryGetByRequestAsync(string requestId, CancellationToken cancellationToken = default) => Task.FromResult(ByRequest(requestId));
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
        public Queue<string?> RunIds { get; } = new();
        public Dictionary<long, Queue<GitHubRunInfo>> Runs { get; } = new();
        public bool HasRun { get; set; } = true;
        public Exception? DispatchError { get; set; }

        public Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default)
        {
            DispatchCalls++;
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
            if (!Runs.TryGetValue(runId, out var queue) || queue.Count == 0)
            {
                return Task.FromResult(new GitHubRunInfo { Id = runId, Status = "queued", CreatedAt = DateTimeOffset.UtcNow });
            }

            var next = queue.Count > 1 ? queue.Dequeue() : queue.Peek();
            return Task.FromResult(next);
        }

        public static GitHubRunInfo Run(string status, string? conclusion = null) => new()
        {
            Id = 501,
            Status = status,
            Conclusion = conclusion,
            DisplayTitle = "SUZ VPN · create · req_test_0001",
            CreatedAt = DateTimeOffset.UtcNow
        };
    }

    private static SessionProvisioningService CreateDirect(FakeApi api) =>
        new(api, null, ApiModes.Direct, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1));

    [Fact]
    public async Task Direct_CreatesAndValidatesSession()
    {
        var api = new FakeApi { CreateResult = TestData.ValidEnvelope() };
        var service = CreateDirect(api);
        var progress = new List<ProvisionProgress>();
        var result = await service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk", TtlSeconds = 21600 }, new SyncProgress(progress));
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
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
        Assert.Contains("IP thoát", ex.UserMessage);
        Assert.Equal("Failed", ex.JobStatus);
    }

    [Fact]
    public async Task Direct_RejectsEnvelopeWithLiteralZeroAllowedIp()
    {
        var envelope = TestData.ValidEnvelope();
        envelope.Connection!.AllowedIps = new List<string> { "0.0.0.0/0" };
        var service = CreateDirect(new FakeApi { CreateResult = envelope });
        await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
    }

    [Fact]
    public async Task GitHub_PollsQueuedInProgressCompleted_ThenReturnsBackendSession()
    {
        var envelope = TestData.ValidEnvelope();
        var api = new FakeApi();
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[]
        {
            FakeGitHub.Run("queued"),
            FakeGitHub.Run("in_progress"),
            FakeGitHub.Run("completed", "success")
        });

        var calls = 0;
        api.ByRequest = _ =>
        {
            calls++;
            return calls >= 3 ? envelope : null;
        };

        var service = new SessionProvisioningService(api, github, ApiModes.GitHub, TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);
        var progress = new List<ProvisionProgress>();
        var result = await service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }, new SyncProgress(progress));

        Assert.Equal("github", result.Transport);
        Assert.Equal("Completed", result.JobStatus);
        Assert.Equal(1, github.DispatchCalls);
        Assert.Contains(progress, p => p.JobStatus == "Queued");
        Assert.Contains(progress, p => p.JobStatus == "In Progress");
        Assert.Contains(progress, p => p.JobStatus == "Completed");
        Assert.DoesNotContain(envelope.Connection!.PresharedKey, string.Join("\n", progress.Select(p => p.Message)));
    }

    [Fact]
    public async Task GitHub_FailedWorkflow_ThrowsAndDoesNotReturnSession()
    {
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("completed", "failure") });
        var api = new FakeApi();
        var service = new SessionProvisioningService(api, github, ApiModes.GitHub, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("thất bại", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_DispatchFailure_IsReportedWithoutLeakingToken()
    {
        var github = new FakeGitHub { DispatchError = new GitHubActionsException(401, "unauthorized", "GitHub token không hợp lệ hoặc đã hết hạn.") };
        var service = new SessionProvisioningService(new FakeApi(), github, ApiModes.GitHub, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);
        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("token", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GitHub_Timeout_WhenQueuedForever()
    {
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("queued") });
        var service = new SessionProvisioningService(new FakeApi(), github, ApiModes.GitHub, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(5));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
        Assert.Equal("Queued", ex.JobStatus);
        Assert.Contains("xếp hàng", ex.UserMessage);
    }

    [Fact]
    public async Task GitHub_SessionReadyButWorkflowNotYetCompleted_StillWaitsForCompleted()
    {
        var envelope = TestData.ValidEnvelope();
        var api = new FakeApi { ByRequest = _ => envelope };
        var github = new FakeGitHub();
        github.Runs[501] = new Queue<GitHubRunInfo>(new[] { FakeGitHub.Run("in_progress") });
        var service = new SessionProvisioningService(api, github, ApiModes.GitHub, TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(2));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" }));
        Assert.Equal("In Progress", ex.JobStatus);
    }

    [Fact]
    public async Task GitHub_DoesNotHangForever_WhenRunCannotBeMatchedButSessionIsActive()
    {
        var envelope = TestData.ValidEnvelope();
        var api = new FakeApi { ByRequest = _ => envelope };
        var github = new FakeGitHub { HasRun = false };
        var service = new SessionProvisioningService(api, github, ApiModes.GitHub, TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask, orphanSessionGrace: TimeSpan.FromMilliseconds(1));
        var clock = DateTimeOffset.UtcNow;
        await Task.Delay(10);
        var result = await service.ProvisionAsync(new ProvisionRequest { RequestId = "req_test_0001", ClientPublicKey = "pk" });
        Assert.Equal("Completed", result.JobStatus);
        Assert.Contains(result.Timeline, t => t.Contains("Không tìm thấy workflow run"));
    }

    [Fact]
    public void ValidateEnvelope_UsesBackendServerTime_NotTheLocalClock()
    {
        // Server clock and local clock are deliberately far apart: a fresh session must be accepted based on server time.
        var envelope = TestData.ValidEnvelope();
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
