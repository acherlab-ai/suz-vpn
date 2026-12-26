using SuzVpn.Core.Api;
using SuzVpn.Core.GitHub;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.Provisioning;

public sealed class ProvisioningException : Exception
{
    public ProvisioningException(string userMessage, string? jobStatus = null, Exception? inner = null)
        : base(userMessage, inner)
    {
        UserMessage = userMessage;
        JobStatus = jobStatus;
    }

    public string UserMessage { get; }
    public string? JobStatus { get; }
}

public sealed record ProvisionProgress(string Phase, string JobStatus, string Message);

public sealed class ProvisionRequest
{
    public string RequestId { get; init; } = string.Empty;
    public string ClientPublicKey { get; init; } = string.Empty;
    public int TtlSeconds { get; init; } = SuzVpnConstants.DefaultSessionTtlSeconds;
    public string? ExcludeExitIp { get; init; }
    public string? Label { get; init; }
}

public sealed class ProvisionResult
{
    public SessionEnvelope Envelope { get; init; } = new();
    public string JobStatus { get; init; } = GitHubRunStates.Completed;
    public string Transport { get; init; } = ApiModes.Direct;
    public IReadOnlyList<string> Timeline { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Provisions a VPN session either directly against the self-managed VPS API, or through a
/// GitHub Actions workflow_dispatch that calls the same VPS API. GitHub runners never carry VPN traffic.
/// </summary>
public sealed class SessionProvisioningService
{
    private readonly ISessionApiClient _api;
    private readonly IGitHubActionsClient? _github;
    private readonly string _mode;
    private readonly TimeSpan _timeout;
    private readonly TimeSpan _pollInterval;
    private readonly TimeSpan _pollIntervalMax;
    private readonly TimeSpan _orphanSessionGrace;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public SessionProvisioningService(
        ISessionApiClient api,
        IGitHubActionsClient? github,
        string mode,
        TimeSpan timeout,
        TimeSpan pollInterval,
        Func<DateTimeOffset>? utcNow = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        TimeSpan? orphanSessionGrace = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        _github = github;
        _mode = ApiModes.IsValid(mode) ? mode : throw new ArgumentException("Chế độ API không hợp lệ.", nameof(mode));
        if (_mode == ApiModes.GitHub && github is null)
        {
            throw new ArgumentException("Chế độ GitHub yêu cầu GitHub client.", nameof(github));
        }

        _timeout = timeout;
        _pollInterval = pollInterval > TimeSpan.Zero ? pollInterval : TimeSpan.FromSeconds(2);
        _pollIntervalMax = TimeSpan.FromSeconds(5);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _delay = delay ?? Task.Delay;
        _orphanSessionGrace = orphanSessionGrace ?? TimeSpan.FromSeconds(25);
    }

    public async Task<ProvisionResult> ProvisionAsync(ProvisionRequest request, IProgress<ProvisionProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.ClientPublicKey))
        {
            throw new ProvisioningException("Thiếu public key của client.");
        }

        return _mode == ApiModes.GitHub
            ? await ProvisionViaGitHubAsync(request, progress, cancellationToken).ConfigureAwait(false)
            : await ProvisionDirectAsync(request, progress, cancellationToken).ConfigureAwait(false);
    }

    private async Task<ProvisionResult> ProvisionDirectAsync(ProvisionRequest request, IProgress<ProvisionProgress>? progress, CancellationToken cancellationToken)
    {
        progress?.Report(new ProvisionProgress("api", GitHubRunStates.InProgress, "Đang gửi yêu cầu tới backend SUZ VPN..."));
        SessionEnvelope envelope;
        try
        {
            envelope = await _api.CreateSessionAsync(new CreateSessionRequest
            {
                RequestId = request.RequestId,
                ClientPublicKey = request.ClientPublicKey,
                TtlSeconds = request.TtlSeconds,
                ExcludeExitIp = request.ExcludeExitIp,
                Label = request.Label
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (ApiException ex)
        {
            throw new ProvisioningException(ex.UserMessage, GitHubRunStates.Failed, ex);
        }
        catch (NetworkRequestException ex)
        {
            throw new ProvisioningException(ex.UserMessage, GitHubRunStates.Failed, ex);
        }

        ValidateEnvelope(envelope);
        progress?.Report(new ProvisionProgress("done", GitHubRunStates.Completed, "Backend đã tạo phiên và peer WireGuard."));
        return new ProvisionResult
        {
            Envelope = envelope,
            JobStatus = GitHubRunStates.Completed,
            Transport = ApiModes.Direct,
            Timeline = new[] { "API trực tiếp: Completed" }
        };
    }

    private async Task<ProvisionResult> ProvisionViaGitHubAsync(ProvisionRequest request, IProgress<ProvisionProgress>? progress, CancellationToken cancellationToken)
    {
        var timeline = new List<string>();
        var github = _github!;
        try
        {
            await github.DispatchAsync(new GitHubDispatchInputs
            {
                Action = "create",
                RequestId = request.RequestId,
                ClientPublicKey = request.ClientPublicKey,
                TtlSeconds = request.TtlSeconds,
                ExcludeExitIp = request.ExcludeExitIp,
                Label = request.Label,
                RequestedBy = "suz-vpn-windows"
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (GitHubActionsException ex)
        {
            throw new ProvisioningException(ex.UserMessage, GitHubRunStates.Failed, ex);
        }

        timeline.Add("Đã gửi workflow_dispatch tới GitHub Actions.");
        progress?.Report(new ProvisionProgress("dispatch", GitHubRunStates.Queued, "Đã gửi yêu cầu workflow_dispatch. Job đang xếp hàng..."));

        var started = _utcNow();
        var deadline = started + _timeout;
        string? lastJobState = null;
        long? runId = null;
        GitHubRunInfo? run = null;
        SessionEnvelope? readyEnvelope = null;
        DateTimeOffset? sessionReadyAt = null;
        var attempt = 0;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt++;

            if (runId is null)
            {
                try
                {
                    var found = await github.FindRunForRequestAsync(request.RequestId, cancellationToken).ConfigureAwait(false);
                    if (found is not null)
                    {
                        runId = found.Id;
                        run = found;
                    }
                }
                catch (GitHubActionsException ex) when (ex.Code is "not_found" or "forbidden" or "unauthorized")
                {
                    throw new ProvisioningException(ex.UserMessage, lastJobState ?? GitHubRunStates.Failed, ex);
                }
                catch (GitHubActionsException ex)
                {
                    progress?.Report(new ProvisionProgress("github", lastJobState ?? GitHubRunStates.Queued, $"Tạm thời chưa đọc được workflow run: {ex.UserMessage}"));
                }
            }
            else
            {
                try
                {
                    run = await github.GetRunAsync(runId.Value, cancellationToken).ConfigureAwait(false);
                }
                catch (GitHubActionsException ex) when (ex.Code is "not_found" or "forbidden" or "unauthorized")
                {
                    throw new ProvisioningException(ex.UserMessage, lastJobState ?? GitHubRunStates.Failed, ex);
                }
                catch (GitHubActionsException)
                {
                    // Transient GitHub API issue: keep polling.
                }
            }

            var jobState = GitHubRunStates.Queued;
            if (run is not null)
            {
                jobState = GitHubRunStates.Map(run.Status, run.Conclusion);
            }

            if (lastJobState != jobState)
            {
                lastJobState = jobState;
                var note = runId is null
                    ? "Đang chờ GitHub tạo workflow run..."
                    : jobState switch
                    {
                        GitHubRunStates.Queued => "Workflow đang xếp hàng (Queued)...",
                        GitHubRunStates.InProgress => "Workflow đang gọi backend (In Progress)...",
                        GitHubRunStates.Completed => "Workflow đã hoàn tất (Completed).",
                        _ => "Workflow thất bại (Failed)."
                    };
                timeline.Add($"GitHub Actions: {jobState}");
                progress?.Report(new ProvisionProgress("github", jobState, note));
            }

            if (readyEnvelope is null)
            {
                try
                {
                    var foundSession = await _api.TryGetByRequestAsync(request.RequestId, cancellationToken).ConfigureAwait(false);
                    if (foundSession is not null)
                    {
                        if (foundSession.Session.IsActive && foundSession.Connection is not null)
                        {
                            ValidateEnvelope(foundSession);
                            readyEnvelope = foundSession;
                            sessionReadyAt = _utcNow();
                            progress?.Report(new ProvisionProgress("session", jobState, "Backend đã tạo phiên. Đang chờ workflow hoàn tất..."));
                        }
                        else if (!foundSession.Session.IsActive)
                        {
                            throw new ProvisioningException($"Phiên vừa tạo đã ở trạng thái {foundSession.Session.Status}.", jobState);
                        }
                    }
                }
                catch (ApiException ex) when (ex.IsUnauthorized || ex.Code == "not_found")
                {
                    throw new ProvisioningException(ex.UserMessage, jobState, ex);
                }
                catch (NetworkRequestException ex)
                {
                    progress?.Report(new ProvisionProgress("api", jobState, $"Tạm thời chưa đọc được phiên: {ex.UserMessage}"));
                }
            }

            if (jobState == GitHubRunStates.Failed)
            {
                var hint = run?.Conclusion is "cancelled" ? "Workflow đã bị hủy." : "Workflow GitHub Actions thất bại. Kiểm tra log workflow (không chứa khóa riêng tư) và secrets SUZ_API_URL/SUZ_API_TOKEN.";
                timeline.Add("GitHub Actions: Failed");
                throw new ProvisioningException(hint, jobState);
            }

            if (readyEnvelope is not null)
            {
                if (jobState == GitHubRunStates.Completed)
                {
                    timeline.Add("Backend: session active");
                    return new ProvisionResult
                    {
                        Envelope = readyEnvelope,
                        JobStatus = GitHubRunStates.Completed,
                        Transport = ApiModes.GitHub,
                        Timeline = timeline
                    };
                }

                // The workflow might use a custom display name that prevents matching the run by request id.
                // The session itself is already live and verified on the backend, so do not keep the user waiting forever.
                if (runId is null && sessionReadyAt is not null && _utcNow() - sessionReadyAt.Value >= _orphanSessionGrace)
                {
                    timeline.Add("Không tìm thấy workflow run khớp request ID; chấp nhận phiên đã active trên backend.");
                    return new ProvisionResult
                    {
                        Envelope = readyEnvelope,
                        JobStatus = GitHubRunStates.Completed,
                        Transport = ApiModes.GitHub,
                        Timeline = timeline
                    };
                }
            }
            else if (jobState == GitHubRunStates.Completed)
            {
                // Completed but no session visible yet: give the API a few more polls.
                if (_utcNow() >= deadline)
                {
                    throw new ProvisioningException("Workflow đã hoàn tất nhưng backend không trả về phiên cho request ID này.", jobState);
                }
            }

            if (_utcNow() >= deadline)
            {
                var message = jobState switch
                {
                    GitHubRunStates.Queued => "Hết thời gian chờ: workflow vẫn đang xếp hàng. Hãy thử lại hoặc dùng chế độ API trực tiếp.",
                    GitHubRunStates.InProgress => "Hết thời gian chờ workflow GitHub Actions. Hãy kiểm tra tab Actions.",
                    _ => "Hết thời gian chờ tạo phiên VPN."
                };
                throw new ProvisioningException(message, jobState);
            }

            var wait = _pollInterval;
            if (attempt > 5)
            {
                wait = TimeSpan.FromMilliseconds(Math.Min(_pollIntervalMax.TotalMilliseconds, _pollInterval.TotalMilliseconds * Math.Min(attempt - 4, 3)));
            }

            var remaining = deadline - _utcNow();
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

    public static void ValidateEnvelope(SessionEnvelope? envelope)
    {
        if (envelope?.Session is null || envelope.Connection is null)
        {
            throw new ProvisioningException("Backend trả về thiếu thông tin kết nối.");
        }

        if (!envelope.Session.IsActive)
        {
            throw new ProvisioningException($"Phiên không ở trạng thái active (hiện tại: {envelope.Session.Status}).");
        }

        if (string.IsNullOrWhiteSpace(envelope.Session.Id) || string.IsNullOrWhiteSpace(envelope.Session.ExitIp) ||
            !System.Net.IPAddress.TryParse(envelope.Session.ExitIp, out var exitIp) || exitIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ProvisioningException("Backend trả về Session ID hoặc IP thoát không hợp lệ.");
        }

        // Compare against the backend's own clock so a skewed local clock cannot reject a fresh session (or accept an expired one).
        var referenceNow = envelope.ServerTime == default ? DateTimeOffset.UtcNow : envelope.ServerTime;
        if (envelope.Session.ExpiresAt <= referenceNow)
        {
            throw new ProvisioningException("Phiên đã hết hạn.");
        }

        var connection = envelope.Connection;
        if (!string.Equals(connection.Protocol, SuzVpnConstants.Protocol, StringComparison.OrdinalIgnoreCase))
        {
            throw new ProvisioningException("Backend chỉ hỗ trợ giao thức WireGuard.");
        }

        try
        {
            // Validates endpoint, keys, client address, DNS, allowed IPs and MTU without needing the private key.
            var probePrivateKey = Convert.ToBase64String(new byte[32] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 });
            SuzVpn.Core.WireGuard.WireGuardConfigBuilder.Validate(probePrivateKey, connection);
        }
        catch (ArgumentException ex)
        {
            throw new ProvisioningException($"Cấu hình phiên từ backend không hợp lệ: {ex.Message}", inner: ex);
        }

        // Enforce a strict IPv4 full tunnel using split /1 routes.
        var allowed = connection.AllowedIps.Select(x => x.Trim()).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var required = new[] { "0.0.0.0/1", "128.0.0.0/1" };
        if (!allowed.SequenceEqual(required, StringComparer.Ordinal))
        {
            throw new ProvisioningException("Backend trả về AllowedIPs không đúng chuẩn full-tunnel IPv4 của SUZ VPN.");
        }
    }
}
