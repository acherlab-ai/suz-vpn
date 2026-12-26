using SuzVpn.Core.GitHub;
using SuzVpn.Core.Models;
using SuzVpn.Core.Provisioning;
using Xunit;

namespace SuzVpn.Core.Tests;

public class GitHubSessionRevokerTests
{
    private const string SessionId = "suz_2612261200_abcdef12";

    private sealed class FakeRevokerGitHub : IGitHubActionsClient
    {
        public List<GitHubDispatchInputs> Dispatches { get; } = new();
        public Queue<GitHubRunInfo> Runs { get; } = new();
        public Exception? DispatchError { get; set; }
        public Exception? FindError { get; set; }
        public bool HasRun { get; set; } = true;
        public int FindCalls { get; private set; }
        public int GetCalls { get; private set; }

        public Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default)
        {
            Dispatches.Add(inputs);
            if (DispatchError is not null)
            {
                throw DispatchError;
            }

            return Task.CompletedTask;
        }

        public Task<GitHubRunInfo?> FindRunForRequestAsync(string requestId, CancellationToken cancellationToken = default)
        {
            FindCalls++;
            if (FindError is not null)
            {
                throw FindError;
            }

            if (!HasRun)
            {
                return Task.FromResult<GitHubRunInfo?>(null);
            }

            return Task.FromResult<GitHubRunInfo?>(new GitHubRunInfo
            {
                Id = 601,
                Status = "queued",
                DisplayTitle = "SUZ VPN · revoke · " + requestId,
                CreatedAt = DateTimeOffset.UtcNow
            });
        }

        public Task<GitHubRunInfo> GetRunAsync(long runId, CancellationToken cancellationToken = default)
        {
            GetCalls++;
            GitHubRunInfo next;
            if (Runs.Count == 0)
            {
                next = new GitHubRunInfo { Id = runId, Status = "queued" };
            }
            else
            {
                next = Runs.Count > 1 ? Runs.Dequeue() : Runs.Peek();
            }

            return Task.FromResult(next);
        }

        public Task<GitHubArtifactInfo?> FindArtifactAsync(long runId, string artifactName, CancellationToken cancellationToken = default) =>
            Task.FromResult<GitHubArtifactInfo?>(null);

        public Task<byte[]> DownloadArtifactFileAsync(long artifactId, string fileName, long maxBytes = 262_144, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public static GitHubRunInfo Run(string status, string? conclusion = null) => new()
        {
            Id = 601,
            Status = status,
            Conclusion = conclusion
        };
    }

    [Fact]
    public async Task Revoke_DispatchesRevokeAndWaitsForCompletedRun()
    {
        var github = new FakeRevokerGitHub();
        github.Runs.Enqueue(FakeRevokerGitHub.Run("in_progress"));
        github.Runs.Enqueue(FakeRevokerGitHub.Run("completed", "success"));
        var service = new GitHubSessionRevoker(github, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);
        var progress = new List<ProvisionProgress>();

        await service.RevokeAsync(SessionId, new SyncProgress(progress));

        var dispatch = Assert.Single(github.Dispatches);
        Assert.Equal("revoke", dispatch.Action);
        Assert.Equal(SessionId, dispatch.SessionId);
        Assert.Matches("^req_[0-9]{14}_[0-9a-f]{16}$", dispatch.RequestId);
        Assert.Equal(string.Empty, dispatch.ClientPublicKey);
        Assert.Null(dispatch.SealPublicKey);
        Assert.Equal("suz-vpn-windows", dispatch.RequestedBy);
        Assert.True(github.FindCalls >= 1);
        Assert.True(github.GetCalls >= 2);
        Assert.Contains(progress, p => p.JobStatus == "In Progress");
        Assert.Contains(progress, p => p.JobStatus == "Completed");
        Assert.Contains(progress, p => p.Phase == "done");
    }

    [Fact]
    public async Task Revoke_FailedWorkflowRun_Throws()
    {
        var github = new FakeRevokerGitHub();
        github.Runs.Enqueue(FakeRevokerGitHub.Run("completed", "failure"));
        var service = new GitHubSessionRevoker(github, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.RevokeAsync(SessionId));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("không thu hồi được", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Revoke_TimesOutWhenRunStaysQueued()
    {
        var github = new FakeRevokerGitHub { HasRun = false };
        var service = new GitHubSessionRevoker(github, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(5));

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.RevokeAsync(SessionId));
        Assert.Equal("Queued", ex.JobStatus);
        Assert.Contains("Hết thời gian chờ", ex.UserMessage);
        Assert.True(github.FindCalls > 1);
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad id")]
    [InlineData("suz/bad")]
    [InlineData("suz_01234567890123456789012345678901234567890123456789012345678901234")]
    public async Task Revoke_RejectsInvalidSessionIdWithoutDispatch(string sessionId)
    {
        var github = new FakeRevokerGitHub();
        var service = new GitHubSessionRevoker(github, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);

        await Assert.ThrowsAsync<ProvisioningException>(() => service.RevokeAsync(sessionId));
        Assert.Empty(github.Dispatches);
    }

    [Fact]
    public async Task Revoke_DispatchFailure_IsReported()
    {
        var github = new FakeRevokerGitHub
        {
            DispatchError = new GitHubActionsException(422, "unprocessable", "GitHub từ chối workflow_dispatch.")
        };
        var service = new GitHubSessionRevoker(github, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.RevokeAsync(SessionId));
        Assert.Equal("Failed", ex.JobStatus);
        Assert.Contains("workflow_dispatch", ex.UserMessage);
        Assert.Equal(0, github.FindCalls);
    }

    [Fact]
    public async Task Revoke_AuthErrorWhilePolling_IsReportedImmediately()
    {
        var github = new FakeRevokerGitHub
        {
            FindError = new GitHubActionsException(401, "unauthorized", "GitHub token không hợp lệ hoặc đã hết hạn.")
        };
        var service = new GitHubSessionRevoker(github, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(1), delay: (_, _) => Task.CompletedTask);

        var ex = await Assert.ThrowsAsync<ProvisioningException>(() => service.RevokeAsync(SessionId));
        Assert.Contains("token", ex.UserMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, github.FindCalls);
    }

    private sealed class SyncProgress : IProgress<ProvisionProgress>
    {
        private readonly List<ProvisionProgress> _list;
        public SyncProgress(List<ProvisionProgress> list) => _list = list;
        public void Report(ProvisionProgress value) => _list.Add(value);
    }
}
