using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.Api;

public interface ISessionApiClient
{
    Task<BackendStatus> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<SessionEnvelope> CreateSessionAsync(CreateSessionRequest request, CancellationToken cancellationToken = default);
    Task<SessionEnvelope?> TryGetByRequestAsync(string requestId, CancellationToken cancellationToken = default);
    Task<SessionEnvelope> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default);
    Task RevokeSessionAsync(string sessionId, CancellationToken cancellationToken = default);
}

public sealed class SessionApiClient : ISessionApiClient, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private readonly string _apiToken;
    private readonly string _baseUrl;

    public SessionApiClient(string baseUrl, string apiToken, HttpClient? httpClient = null)
    {
        _baseUrl = ValidateBaseUrl(baseUrl);
        if (string.IsNullOrWhiteSpace(apiToken))
        {
            throw new ArgumentException("API token không được để trống.", nameof(apiToken));
        }

        _apiToken = apiToken;
        if (httpClient is null)
        {
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
            _ownsHttpClient = true;
        }
        else
        {
            _http = httpClient;
            _ownsHttpClient = false;
        }
    }

    public static string ValidateBaseUrl(string? baseUrl)
    {
        var trimmed = (baseUrl ?? string.Empty).Trim().TrimEnd('/');
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && AppConfig.IsLoopbackHttp(uri))))
        {
            throw new ArgumentException("Backend URL phải là HTTPS (HTTP chỉ cho phép với localhost).", nameof(baseUrl));
        }

        if (uri.Host.Equals("0.0.0.0", StringComparison.Ordinal) || uri.Host.Equals("::", StringComparison.Ordinal))
        {
            throw new ArgumentException("Backend URL không hợp lệ.", nameof(baseUrl));
        }

        return trimmed;
    }

    public async Task<BackendStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        using var response = await SendAsync(HttpMethod.Get, "/v1/status", null, cancellationToken).ConfigureAwait(false);
        return await ReadAsync<BackendStatus>(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SessionEnvelope> CreateSessionAsync(CreateSessionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        using var response = await SendAsync(HttpMethod.Post, "/v1/sessions", request, cancellationToken).ConfigureAwait(false);
        return await ReadAsync<SessionEnvelope>(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SessionEnvelope?> TryGetByRequestAsync(string requestId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        using var response = await SendAsync(HttpMethod.Get, $"/v1/sessions/by-request/{Uri.EscapeDataString(requestId)}", null, cancellationToken, allowNotFound: true).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        return await ReadAsync<SessionEnvelope>(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SessionEnvelope> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        using var response = await SendAsync(HttpMethod.Get, $"/v1/sessions/{Uri.EscapeDataString(sessionId)}", null, cancellationToken).ConfigureAwait(false);
        return await ReadAsync<SessionEnvelope>(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task RevokeSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        using var response = await SendAsync(HttpMethod.Delete, $"/v1/sessions/{Uri.EscapeDataString(sessionId)}", null, cancellationToken, allowNotFound: true).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return;
        }

        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body, CancellationToken cancellationToken, bool allowNotFound = false)
    {
        using var request = new HttpRequestMessage(method, _baseUrl + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd($"SUZ-VPN/{SuzVpnConstants.Version}");
        if (body is not null)
        {
            request.Content = JsonContent.Create(body, options: JsonOptions);
        }

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new NetworkRequestException("Backend không phản hồi kịp. Hãy kiểm tra kết nối mạng hoặc địa chỉ backend.", new TimeoutException());
        }
        catch (HttpRequestException ex)
        {
            throw new NetworkRequestException("Không kết nối được tới backend. Hãy kiểm tra Backend URL, chứng chỉ TLS và mạng.", ex);
        }

        if (!response.IsSuccessStatusCode && !(allowNotFound && response.StatusCode == HttpStatusCode.NotFound))
        {
            var (code, message) = await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
            response.Dispose();
            throw new ApiException((int)response.StatusCode, code, message, ApiException.UserMessageFor(code, (int)response.StatusCode));
        }

        return response;
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var (code, message) = await ReadErrorAsync(response, cancellationToken).ConfigureAwait(false);
        throw new ApiException((int)response.StatusCode, code, message, ApiException.UserMessageFor(code, (int)response.StatusCode));
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        var value = await ReadResponseAsync<T>(response, cancellationToken).ConfigureAwait(false);
        if (value is null)
        {
            throw new ApiException((int)response.StatusCode, "invalid_response", null, "Backend trả về dữ liệu rỗng.");
        }

        return value;
    }

    private static async Task<T?> ReadResponseAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<T>(JsonOptions, cancellationToken).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            throw new ApiException((int)response.StatusCode, "invalid_response", null, "Backend trả về dữ liệu không hợp lệ.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new NetworkRequestException("Backend không phản hồi kịp. Hãy kiểm tra kết nối mạng hoặc địa chỉ backend.", new TimeoutException());
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            throw new NetworkRequestException("Kết nối bị ngắt khi đọc phản hồi từ backend. Hãy thử lại.", ex);
        }
    }

    private static async Task<(string Code, string? Message)> ReadErrorAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var raw = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (raw.Length > 8192)
            {
                raw = raw[..8192];
            }

            if (string.IsNullOrWhiteSpace(raw))
            {
                return ("http_error", null);
            }

            using var document = JsonDocument.Parse(raw);
            if (document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object)
            {
                var code = error.TryGetProperty("code", out var codeElement) ? codeElement.GetString() ?? "http_error" : "http_error";
                var message = error.TryGetProperty("message", out var messageElement) ? messageElement.GetString() : null;
                return (code, message);
            }
        }
        catch (JsonException)
        {
            // Non-JSON error body: do not propagate raw content.
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
        {
            // Ignore transport failures while reading an error body.
        }

        return ("http_error", null);
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
