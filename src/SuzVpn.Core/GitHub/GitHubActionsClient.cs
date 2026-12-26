using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.GitHub;

public sealed class GitHubActionsException : Exception
{
    public GitHubActionsException(int statusCode, string code, string userMessage) : base(userMessage)
    {
        StatusCode = statusCode;
        Code = code;
        UserMessage = userMessage;
    }

    public int StatusCode { get; }
    public string Code { get; }
    public string UserMessage { get; }
}

public sealed class GitHubClientOptions
{
    public string Owner { get; init; } = string.Empty;
    public string Repo { get; init; } = string.Empty;
    public string WorkflowFile { get; init; } = SuzVpnConstants.GitHubWorkflowFile;

    /// <summary>Optional branch/tag. When empty the repository's default branch is resolved through the API.</summary>
    public string Ref { get; init; } = string.Empty;

    public string ApiBaseUrl { get; init; } = SuzVpnConstants.GitHubApiBaseUrl;
}

public interface IGitHubActionsClient
{
    Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default);
    Task<GitHubRunInfo?> FindRunForRequestAsync(string requestId, CancellationToken cancellationToken = default);
    Task<GitHubRunInfo> GetRunAsync(long runId, CancellationToken cancellationToken = default);
    Task<GitHubArtifactInfo?> FindArtifactAsync(long runId, string artifactName, CancellationToken cancellationToken = default);
    Task<byte[]> DownloadArtifactFileAsync(long artifactId, string fileName, long maxBytes = 262_144, CancellationToken cancellationToken = default);
}

public sealed class GitHubActionsClient : IGitHubActionsClient, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly GitHubClientOptions _options;
    private readonly string _token;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private string? _resolvedRef;

    public GitHubActionsClient(GitHubClientOptions options, string token, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new ArgumentException("GitHub token không được để trống.", nameof(token));
        }

        if (string.IsNullOrWhiteSpace(options.Owner) || string.IsNullOrWhiteSpace(options.Repo))
        {
            throw new ArgumentException("Thiếu GitHub owner/repository.", nameof(options));
        }

        if (!Uri.TryCreate(options.ApiBaseUrl, UriKind.Absolute, out var apiUri) || apiUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("GitHub API URL phải là HTTPS.", nameof(options));
        }

        _options = options;
        _token = token;
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
        _ownsHttpClient = httpClient is null;
    }

    public async Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        var targetRef = await ResolveRefAsync(cancellationToken).ConfigureAwait(false);
        var payload = new
        {
            @ref = targetRef,
            inputs = new Dictionary<string, string>
            {
                ["action"] = string.IsNullOrWhiteSpace(inputs.Action) ? "create" : inputs.Action,
                ["request_id"] = inputs.RequestId,
                ["client_public_key"] = inputs.ClientPublicKey,
                ["seal_public_key"] = inputs.SealPublicKey ?? string.Empty,
                ["ttl_seconds"] = inputs.TtlSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["exclude_exit_ip"] = inputs.ExcludeExitIp ?? string.Empty,
                ["label"] = inputs.Label ?? string.Empty,
                ["session_id"] = inputs.SessionId ?? string.Empty,
                ["requested_by"] = inputs.RequestedBy ?? "suz-vpn-windows"
            }
        };

        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}/actions/workflows/{Uri.EscapeDataString(_options.WorkflowFile)}/dispatches";
        using var request = CreateRequest(HttpMethod.Post, path);
        request.Content = JsonContent.Create(payload, options: JsonOptions);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "dispatch", cancellationToken).ConfigureAwait(false);
    }

    public async Task<GitHubRunInfo?> FindRunForRequestAsync(string requestId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}/actions/workflows/{Uri.EscapeDataString(_options.WorkflowFile)}/runs?event=workflow_dispatch&per_page=30";
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "list-runs", cancellationToken).ConfigureAwait(false);

        var list = await ReadAsync<WorkflowRunsResponse>(response, cancellationToken).ConfigureAwait(false);
        var run = list.WorkflowRuns
            .Where(r => (r.DisplayTitle ?? string.Empty).Contains(requestId, StringComparison.Ordinal) ||
                        (r.Name ?? string.Empty).Contains(requestId, StringComparison.Ordinal))
            .OrderByDescending(r => r.CreatedAt)
            .FirstOrDefault();
        return run is null ? null : ToRunInfo(run);
    }

    public async Task<GitHubRunInfo> GetRunAsync(long runId, CancellationToken cancellationToken = default)
    {
        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}/actions/runs/{runId.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "get-run", cancellationToken).ConfigureAwait(false);
        return await ReadAsync<GitHubRunInfo>(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task<GitHubArtifactInfo?> FindArtifactAsync(long runId, string artifactName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(artifactName);
        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}/actions/runs/{runId.ToString(System.Globalization.CultureInfo.InvariantCulture)}/artifacts?per_page=100";
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "find-artifacts", cancellationToken).ConfigureAwait(false);

        var list = await ReadAsync<WorkflowArtifactsResponse>(response, cancellationToken).ConfigureAwait(false);
        var artifact = list.Artifacts
            .Where(a => string.Equals(a.Name, artifactName, StringComparison.Ordinal) && !a.Expired)
            .OrderByDescending(a => a.CreatedAt)
            .FirstOrDefault();
        if (artifact is null)
        {
            return null;
        }

        return new GitHubArtifactInfo
        {
            Id = artifact.Id,
            Name = artifact.Name ?? string.Empty,
            SizeInBytes = artifact.SizeInBytes,
            Expired = artifact.Expired,
            CreatedAt = artifact.CreatedAt
        };
    }

    public async Task<byte[]> DownloadArtifactFileAsync(long artifactId, string fileName, long maxBytes = 262_144, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        if (maxBytes < 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes));
        }

        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}/actions/artifacts/{artifactId.ToString(System.Globalization.CultureInfo.InvariantCulture)}/zip";
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "download-artifact", cancellationToken).ConfigureAwait(false);
        if (response.Content.Headers.ContentLength is > 0 && response.Content.Headers.ContentLength > maxBytes)
        {
            throw new GitHubActionsException((int)response.StatusCode, "artifact_too_large", "Artifact phiên vượt quá dung lượng cho phép.");
        }

        byte[] zipBytes;
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > maxBytes)
                {
                    throw new GitHubActionsException((int)response.StatusCode, "artifact_too_large", "Artifact phiên vượt quá dung lượng cho phép.");
                }

                buffer.Write(chunk, 0, read);
            }

            zipBytes = buffer.ToArray();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new GitHubActionsException(0, "timeout", "Tải artifact phiên từ GitHub quá lâu. Hãy thử lại.");
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException)
        {
            throw new GitHubActionsException(0, "network", "Không tải được artifact phiên từ GitHub. Hãy thử lại.");
        }

        try
        {
            await using var zipStream = new MemoryStream(zipBytes, writable: false);
            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read);
            var entry = archive.Entries.FirstOrDefault(e =>
                string.Equals(Path.GetFileName(e.FullName), fileName, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                throw new GitHubActionsException(0, "artifact_invalid", "Artifact phiên không chứa tệp mong đợi.");
            }

            if (entry.Length <= 0)
            {
                throw new GitHubActionsException(0, "artifact_invalid", "Tệp trong artifact phiên có dung lượng không hợp lệ.");
            }

            if (entry.Length > maxBytes)
            {
                throw new GitHubActionsException(0, "artifact_too_large", "Artifact phiên vượt quá dung lượng cho phép.");
            }

            using var entryStream = entry.Open();
            using var output = new MemoryStream((int)entry.Length);
            var chunk = new byte[8192];
            int read;
            long total = 0;
            while ((read = await entryStream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    throw new GitHubActionsException(0, "artifact_too_large", "Artifact phiên vượt quá dung lượng cho phép.");
                }

                output.Write(chunk, 0, read);
            }

            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            throw new GitHubActionsException(0, "artifact_invalid", "Artifact phiên không phải tệp ZIP hợp lệ.");
        }
    }

    private async Task<string> ResolveRefAsync(CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(_options.Ref))
        {
            return _options.Ref.Trim();
        }

        if (!string.IsNullOrWhiteSpace(_resolvedRef))
        {
            return _resolvedRef!;
        }

        var path = $"/repos/{Uri.EscapeDataString(_options.Owner)}/{Uri.EscapeDataString(_options.Repo)}";
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, "get-repo", cancellationToken).ConfigureAwait(false);
        var repository = await ReadAsync<RepositoryDto>(response, cancellationToken).ConfigureAwait(false);
        var branch = (repository.DefaultBranch ?? string.Empty).Trim();
        if (branch.Length is 0 or > 200 || branch.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '_' or '-' or '/')))
        {
            throw new GitHubActionsException(0, "invalid_response", "GitHub không trả về nhánh mặc định hợp lệ cho repository.");
        }

        _resolvedRef = branch;
        return branch;
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, _options.ApiBaseUrl.TrimEnd('/') + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.UserAgent.ParseAdd($"SUZ-VPN/{SuzVpnConstants.Version}");
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        return request;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new GitHubActionsException(0, "timeout", "GitHub API không phản hồi kịp. Hãy thử lại.");
        }
        catch (HttpRequestException)
        {
            throw new GitHubActionsException(0, "network", "Không kết nối được tới GitHub API. Hãy kiểm tra mạng.");
        }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, string operation, CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var status = (int)response.StatusCode;
        string? code = null;
        try
        {
            var raw = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (raw.Length <= 16384 && !string.IsNullOrWhiteSpace(raw))
            {
                using var document = JsonDocument.Parse(raw);
                if (document.RootElement.TryGetProperty("message", out var message))
                {
                    code = message.GetString();
                }
            }
        }
        catch (JsonException)
        {
            // Ignore body.
        }

        var rateRemaining = response.Headers.TryGetValues("x-ratelimit-remaining", out var values) ? values.FirstOrDefault() : null;
        var secondaryRateLimit = status == 403 && (code?.Contains("rate limit", StringComparison.OrdinalIgnoreCase) ?? false);
        if (status == 429 || (status == 403 && (rateRemaining == "0" || secondaryRateLimit)))
        {
            throw new GitHubActionsException(status, "rate_limited", "GitHub API đã hết giới hạn tần suất. Hãy thử lại sau ít phút.");
        }

        var userMessage = (status, operation) switch
        {
            (401, _) => "GitHub token không hợp lệ hoặc đã hết hạn.",
            (403, _) => "GitHub token không có quyền với repository hoặc workflow này.",
            (404, "dispatch") or (404, "list-runs") or (404, "get-run") or (404, "get-repo") =>
                "Không tìm thấy repository hoặc workflow trên GitHub. Kiểm tra link repo, workflow vpn-session.yml và quyền token.",
            (404, "find-artifacts") or (404, "download-artifact") =>
                "Không tìm thấy artifact phiên trên GitHub (có thể đã hết hạn hoặc bị xóa).",
            (410, "find-artifacts") or (410, "download-artifact") => "Artifact phiên đã hết hạn trên GitHub.",
            (422, "dispatch") => "GitHub từ chối workflow_dispatch. Workflow phải tồn tại trên nhánh mặc định và có input hợp lệ.",
            (409, _) => "Repository đang trống hoặc chưa có nhánh mặc định.",
            _ => $"GitHub API trả về lỗi HTTP {status}."
        };

        var errorCode = status switch
        {
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            410 => "expired",
            422 => "unprocessable",
            _ => "http_error"
        };

        throw new GitHubActionsException(status, errorCode, userMessage);
    }

    private async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var value = await response.Content.ReadFromJsonAsync<T>(JsonOptions, cancellationToken).ConfigureAwait(false);
            return value ?? throw new GitHubActionsException((int)response.StatusCode, "invalid_response", "GitHub API trả về dữ liệu rỗng.");
        }
        catch (JsonException)
        {
            throw new GitHubActionsException((int)response.StatusCode, "invalid_response", "GitHub API trả về dữ liệu không hợp lệ.");
        }
    }

    private sealed class WorkflowRunsResponse
    {
        [JsonPropertyName("workflow_runs")]
        public List<RunDto> WorkflowRuns { get; set; } = new();
    }

    private sealed class RunDto
    {
        [JsonPropertyName("id")]
        public long Id { get; set; }

        [JsonPropertyName("status")]
        public string? Status { get; set; }

        [JsonPropertyName("conclusion")]
        public string? Conclusion { get; set; }

        [JsonPropertyName("display_title")]
        public string? DisplayTitle { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("html_url")]
        public string? HtmlUrl { get; set; }

        [JsonPropertyName("created_at")]
        public DateTimeOffset CreatedAt { get; set; }

        [JsonPropertyName("run_started_at")]
        public DateTimeOffset? RunStartedAt { get; set; }

        [JsonPropertyName("updated_at")]
        public DateTimeOffset? UpdatedAt { get; set; }
    }

    private sealed class WorkflowArtifactsResponse
    {
        [JsonPropertyName("total_count")]
        public int TotalCount { get; set; }

        [JsonPropertyName("artifacts")]
        public List<ArtifactDto> Artifacts { get; set; } = new();
    }

    private sealed class ArtifactDto
    {
        [JsonPropertyName("id")]
        public long Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("size_in_bytes")]
        public long SizeInBytes { get; set; }

        [JsonPropertyName("expired")]
        public bool Expired { get; set; }

        [JsonPropertyName("created_at")]
        public DateTimeOffset CreatedAt { get; set; }
    }

    private sealed class RepositoryDto
    {
        [JsonPropertyName("default_branch")]
        public string? DefaultBranch { get; set; }
    }

    private static GitHubRunInfo ToRunInfo(RunDto dto) => new()
    {
        Id = dto.Id,
        Status = dto.Status ?? string.Empty,
        Conclusion = dto.Conclusion,
        DisplayTitle = dto.DisplayTitle ?? string.Empty,
        Name = dto.Name ?? string.Empty,
        HtmlUrl = dto.HtmlUrl ?? string.Empty,
        CreatedAt = dto.CreatedAt,
        RunStartedAt = dto.RunStartedAt,
        UpdatedAt = dto.UpdatedAt
    };

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
