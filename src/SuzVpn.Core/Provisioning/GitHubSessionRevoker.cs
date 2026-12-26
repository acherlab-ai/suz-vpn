using System.Text.RegularExpressions;
using SuzVpn.Core.GitHub;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.Provisioning;

/// <summary>
/// Asks the repository's GitHub Actions workflow to revoke a session on the self-managed backend.
/// Used in GitHub mode because the client never stores the backend API URL/token.
/// </summary>
public sealed class GitHubSessionRevoker
{
    private static readonly Regex SessionIdRegex = new("^[A-Za-z0-9_.-]{1,64}$", RegexOptions.Compiled);

    private readonly IGitHubActionsClient _github;
    private readonly TimeSpan _timeout;
    private readonly TimeSpan _pollInterval;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public GitHubSessionRevoker(
        IGitHubActionsClient github,
        TimeSpan timeout,
        TimeSpan pollInterval,
        Func<DateTimeOffset>? utcNow = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _github = github ?? throw new ArgumentNullException(nameof(github));
        _timeout = timeout;
        _pollInterval = pollInterval > TimeSpan.Zero ? pollInterval : TimeSpan.FromSeconds(2);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _delay = delay ?? Task.Delay;
    }

    public async Task RevokeAsync(string sessionId, IProgress<ProvisionProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!SessionIdRegex.IsMatch(sessionId ?? string.Empty))
        {
            throw new ProvisioningException("Session ID không hợp lệ.");
        }

        var requestId = RequestIdGenerator.NewRequestId();
        try
        {
            await _github.DispatchAsync(new GitHubDispatchInputs
            {
                Action = "revoke",
                RequestId = requestId,
                SessionId = sessionId,
                RequestedBy = "suz-vpn-windows"
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (GitHubActionsException ex)
        {
            throw new ProvisioningException(ex.UserMessage, GitHubRunStates.Failed, ex);
        }

        progress?.Report(new ProvisionProgress("dispatch", GitHubRunStates.Queued, "Đã gửi yêu cầu thu hồi phiên tới GitHub Actions..."));

        var deadline = _utcNow() + _timeout;
        var lastState = GitHubRunStates.Queued;
        string? lastReported = null;
        long? runId = null;
        GitHubRunInfo? run = null;
        var attempt = 0;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt++;
            try
            {
                if (runId is null)
                {
                    var found = await _github.FindRunForRequestAsync(requestId, cancellationToken).ConfigureAwait(false);
                    if (found is not null)
                    {
                        runId = found.Id;
                        run = found;
                    }
                }
                else
                {
                    run = await _github.GetRunAsync(runId.Value, cancellationToken).ConfigureAwait(false);
                }

                if (run is not null)
                {
                    lastState = GitHubRunStates.Map(run.Status, run.Conclusion);
                    if (lastReported != lastState)
                    {
                        lastReported = lastState;
                        var message = lastState switch
                        {
                            GitHubRunStates.Queued => "Workflow thu hồi phiên đang xếp hàng...",
                            GitHubRunStates.InProgress => "Workflow đang thu hồi phiên trên backend...",
                            GitHubRunStates.Completed => "Workflow đã thu hồi phiên.",
                            _ => "Workflow thu hồi phiên thất bại."
                        };
                        progress?.Report(new ProvisionProgress("github", lastState, message));
                    }

                    if (lastState == GitHubRunStates.Completed)
                    {
                        progress?.Report(new ProvisionProgress("done", GitHubRunStates.Completed, "Backend đã thu hồi phiên theo xác nhận của workflow."));
                        return;
                    }

                    if (lastState == GitHubRunStates.Failed)
                    {
                        throw new ProvisioningException("Workflow GitHub Actions không thu hồi được phiên. Kiểm tra log workflow và secrets SUZ_API_URL/SUZ_API_TOKEN.", lastState);
                    }
                }
            }
            catch (GitHubActionsException ex) when (ex.Code is "not_found" or "forbidden" or "unauthorized")
            {
                throw new ProvisioningException(ex.UserMessage, lastState, ex);
            }
            catch (GitHubActionsException ex) when (ex.Code == "rate_limited")
            {
                progress?.Report(new ProvisionProgress("github", lastState, ex.UserMessage));
            }
            catch (GitHubActionsException)
            {
                // Transient GitHub API issue: keep polling.
            }

            if (_utcNow() >= deadline)
            {
                throw new ProvisioningException("Hết thời gian chờ GitHub Actions xác nhận thu hồi phiên. Phiên có thể vẫn còn hiệu lực đến khi hết hạn.", lastState);
            }

            var remaining = deadline - _utcNow();
            var wait = attempt > 5 ? TimeSpan.FromMilliseconds(Math.Min(5000, _pollInterval.TotalMilliseconds * 3)) : _pollInterval;
            if (wait > remaining)
            {
                wait = remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
            }

            if (wait > TimeSpan.Zero)
            {
                await _delay(wait, cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
