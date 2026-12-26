using System.Security.Cryptography;
using System.Text.Json;
using SuzVpn.Core.Api;
using SuzVpn.Core.Crypto;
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

    /// <summary>
    /// One-time X25519 private key used only in GitHub mode. It stays in process memory and is zeroed
    /// after the sealed envelope artifact is decrypted; the matching public key is sent to the workflow.
    /// </summary>
    public byte[]? SealPrivateKey { get; init; }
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
/// GitHub Actions workflow_dispatch that calls the same VPS API from the repo's secrets.
/// In GitHub mode the workflow never sees the session keys in plaintext: the backend seals the
/// envelope to a per-request X25519 key and the client decrypts the downloaded artifact locally.
/// GitHub runners never carry VPN traffic.
/// </summary>
public sealed class SessionProvisioningService
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly ISessionApiClient? _api;
    private readonly IGitHubActionsClient? _github;
    private readonly string _mode;
    private readonly TimeSpan _timeout;
    private readonly TimeSpan _pollInterval;
    private readonly TimeSpan _pollIntervalMax;
    private readonly TimeSpan _artifactGrace;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;

    public SessionProvisioningService(
        ISessionApiClient? api,
        IGitHubActionsClient? github,
        string mode,
        TimeSpan timeout,
        TimeSpan pollInterval,
        Func<DateTimeOffset>? utcNow = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        TimeSpan? artifactGrace = null)
    {
        _mode = ApiModes.IsValid(mode) ? mode : throw new ArgumentException("Chế độ API không hợp lệ.", nameof(mode));
        if (_mode == ApiModes.Direct && api is null)
        {
            throw new ArgumentException("Chế độ API trực tiếp yêu cầu API client.", nameof(api));
        }

        if (_mode == ApiModes.GitHub && github is null)
        {
            throw new ArgumentException("Chế độ GitHub yêu cầu GitHub client.", nameof(github));
        }

        _api = api;
        _github = github;
        _timeout = timeout;
        _pollInterval = pollInterval > TimeSpan.Zero ? pollInterval : TimeSpan.FromSeconds(2);
        _pollIntervalMax = TimeSpan.FromSeconds(5);
        _artifactGrace = artifactGrace ?? TimeSpan.FromSeconds(15);
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _delay = delay ?? Task.Delay;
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
            envelope = await _api!.CreateSessionAsync(new CreateSessionRequest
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
        ValidateBinding(envelope, request);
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
        if (request.SealPrivateKey is not { Length: 32 })
        {
            throw new ProvisioningException("Thiếu khóa tạm X25519 để nhận phiên đã mã hóa.");
        }

        string sealPublicKey;
        try
        {
            sealPublicKey = EnvelopeSealer.EncodePublicKey(request.SealPrivateKey);
        }
        catch (ArgumentException ex)
        {
            throw new ProvisioningException("Khóa tạm X25519 không hợp lệ.", GitHubRunStates.Failed, ex);
        }

        try
        {
            await github.DispatchAsync(new GitHubDispatchInputs
            {
                Action = "create",
                RequestId = request.RequestId,
                ClientPublicKey = request.ClientPublicKey,
                SealPublicKey = sealPublicKey,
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
        var artifactName = "suz-session-" + request.RequestId;
        string? lastJobState = null;
        long? runId = null;
        GitHubRunInfo? run = null;
        DateTimeOffset? runCompletedAt = null;
        var artifactNoteShown = false;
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
                        GitHubRunStates.InProgress => "Workflow đang tạo phiên và mã hóa envelope (In Progress)...",
                        GitHubRunStates.Completed => "Workflow đã hoàn tất (Completed). Đang nhận artifact phiên mã hóa...",
                        _ => "Workflow thất bại (Failed)."
                    };
                timeline.Add($"GitHub Actions: {jobState}");
                progress?.Report(new ProvisionProgress("github", jobState, note));
            }

            if (jobState == GitHubRunStates.Failed)
            {
                var hint = run?.Conclusion is "cancelled"
                    ? "Workflow đã bị hủy."
                    : "Workflow GitHub Actions thất bại. Kiểm tra log workflow (không chứa khóa riêng tư), secrets SUZ_API_URL/SUZ_API_TOKEN và backend đã cập nhật bản hỗ trợ mã hóa phiên.";
                timeline.Add("GitHub Actions: Failed");
                throw new ProvisioningException(hint, jobState);
            }

            if (runId is not null)
            {
                GitHubArtifactInfo? artifact = null;
                try
                {
                    artifact = await github.FindArtifactAsync(runId.Value, artifactName, cancellationToken).ConfigureAwait(false);
                }
                catch (GitHubActionsException ex) when (ex.Code is "not_found" or "forbidden" or "unauthorized")
                {
                    throw new ProvisioningException(ex.UserMessage, jobState, ex);
                }
                catch (GitHubActionsException ex)
                {
                    progress?.Report(new ProvisionProgress("artifact", jobState, $"Tạm thời chưa đọc được artifact phiên: {ex.UserMessage}"));
                }

                if (artifact is not null)
                {
                    if (!artifactNoteShown)
                    {
                        artifactNoteShown = true;
                        timeline.Add("Đã nhận artifact phiên mã hóa.");
                        progress?.Report(new ProvisionProgress("artifact", jobState, "Đã thấy artifact phiên mã hóa. Đang tải và giải mã cục bộ..."));
                    }

                    byte[]? sealedJson = null;
                    try
                    {
                        sealedJson = await github.DownloadArtifactFileAsync(artifact.Id, "sealed.json", cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (GitHubActionsException ex) when (ex.Code is "not_found" or "expired")
                    {
                        progress?.Report(new ProvisionProgress("artifact", jobState, ex.UserMessage));
                    }
                    catch (GitHubActionsException ex) when (ex.Code is "forbidden" or "unauthorized")
                    {
                        throw new ProvisioningException(ex.UserMessage, jobState, ex);
                    }
                    catch (GitHubActionsException ex) when (ex.Code is "artifact_invalid" or "artifact_too_large")
                    {
                        throw new ProvisioningException(ex.UserMessage, jobState, ex);
                    }
                    catch (GitHubActionsException ex)
                    {
                        progress?.Report(new ProvisionProgress("artifact", jobState, $"Tạm thời chưa tải được artifact phiên: {ex.UserMessage}"));
                    }

                    if (sealedJson is not null)
                    {
                        var envelope = OpenSealedEnvelope(sealedJson, request.SealPrivateKey, request.RequestId);
                        ValidateEnvelope(envelope);
                        ValidateBinding(envelope, request);
                        progress?.Report(new ProvisionProgress("done", GitHubRunStates.Completed, "Đã giải mã và xác minh phiên cục bộ."));
                        timeline.Add("Giải mã envelope cục bộ: thành công");
                        return new ProvisionResult
                        {
                            Envelope = envelope,
                            JobStatus = GitHubRunStates.Completed,
                            Transport = ApiModes.GitHub,
                            Timeline = timeline
                        };
                    }
                }
                else if (jobState == GitHubRunStates.Completed)
                {
                    runCompletedAt ??= _utcNow();
                    if (_utcNow() - runCompletedAt.Value >= _artifactGrace)
                    {
                        timeline.Add("GitHub Actions: artifact không tồn tại");
                        throw new ProvisioningException(
                            "Workflow đã hoàn tất nhưng không tìm thấy artifact phiên đã mã hóa. Hãy dùng workflow vpn-session.yml phiên bản mới và backend đã cập nhật hỗ trợ mã hóa phiên.",
                            jobState);
                    }
                }
            }

            if (_utcNow() >= deadline)
            {
                var message = jobState switch
                {
                    GitHubRunStates.Queued => "Hết thời gian chờ: workflow vẫn đang xếp hàng. Hãy thử lại hoặc dùng chế độ API trực tiếp.",
                    GitHubRunStates.InProgress => "Hết thời gian chờ workflow GitHub Actions. Hãy kiểm tra tab Actions.",
                    GitHubRunStates.Completed => "Workflow đã hoàn tất nhưng chưa nhận được artifact phiên đã mã hóa trong thời gian chờ.",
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

    private static SessionEnvelope OpenSealedEnvelope(byte[] sealedJson, byte[] sealPrivateKey, string requestId)
    {
        SealedEnvelope? sealedEnvelope;
        try
        {
            sealedEnvelope = JsonSerializer.Deserialize<SealedEnvelope>(sealedJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new ProvisioningException("Artifact phiên từ GitHub Actions không đúng định dạng.", GitHubRunStates.Completed, ex);
        }

        byte[] plaintext;
        try
        {
            plaintext = EnvelopeSealer.Open(sealedEnvelope, sealPrivateKey, requestId);
        }
        catch (SealedEnvelopeException ex)
        {
            throw new ProvisioningException("Không giải mã được phiên từ artifact GitHub Actions. Artifact có thể không khớp khóa tạm hoặc đã bị sửa.", GitHubRunStates.Completed, ex);
        }

        try
        {
            var envelope = JsonSerializer.Deserialize<SessionEnvelope>(plaintext, JsonOptions);
            return envelope ?? throw new ProvisioningException("Phiên giải mã từ GitHub Actions bị rỗng.", GitHubRunStates.Completed);
        }
        catch (JsonException ex)
        {
            throw new ProvisioningException("Phiên giải mã từ GitHub Actions không đúng định dạng.", GitHubRunStates.Completed, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void ValidateBinding(SessionEnvelope envelope, ProvisionRequest request)
    {
        if (!string.Equals(envelope.Session.RequestId, request.RequestId, StringComparison.Ordinal) ||
            !string.Equals(envelope.Session.ClientPublicKey, request.ClientPublicKey, StringComparison.Ordinal))
        {
            throw new ProvisioningException("Phiên backend trả về không khớp request ID hoặc public key của client.");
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
