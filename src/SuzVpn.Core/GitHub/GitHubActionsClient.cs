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
    public string WorkflowFile { get; init; } = "vpn-session.yml";
    public string Ref { get; init; } = "main";
    public string ApiBaseUrl { get; init; } = "https://api.github.com";
}

public interface IGitHubActionsClient
{
    Task DispatchAsync(GitHubDispatchInputs inputs, CancellationToken cancellationToken = default);
    Task<GitHubRunInfo?> FindRunForRequestAsync(string requestId, CancellationToken cancellationToken = default);
    Task<GitHubRunInfo> GetRunAsync(long runId, CancellationToken cancellationToken = default);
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
        var payload = new
        {
            @ref = _options.Ref,
            inputs = new Dictionary<string, string>
            {
                ["action"] = string.IsNullOrWhiteSpace(inputs.Action) ? "create" : inputs.Action,
                ["request_id"] = inputs.RequestId,
                ["client_public_key"] = inputs.ClientPublicKey,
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
        if (status == 403 && rateRemaining == "0")
        {
            throw new GitHubActionsException(status, "rate_limited", "GitHub API đã hết giới hạn tần suất. Hãy thử lại sau ít phút.");
        }

        var userMessage = (status, operation) switch
        {
            (401, _) => "GitHub token không hợp lệ hoặc đã hết hạn.",
            (403, _) => "GitHub token không có quyền với repository hoặc workflow này.",
            (404, "dispatch") or (404, "list-runs") or (404, "get-run") => "Không tìm thấy repository hoặc workflow trên GitHub. Kiểm tra owner/repo, workflow file và quyền token.",
            (422, "dispatch") => "GitHub từ chối workflow_dispatch. Workflow phải tồn tại trên nhánh được chọn và có input hợp lệ.",
            (409, _) => "Repository đang trống hoặc chưa có nhánh được chọn.",
            _ => $"GitHub API trả về lỗi HTTP {status}."
        };

        var errorCode = status switch
        {
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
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
