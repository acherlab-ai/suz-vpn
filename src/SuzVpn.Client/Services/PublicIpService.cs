using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using SuzVpn.Core;

namespace SuzVpn.Client.Services;

public interface IPublicIpService
{
    /// <summary>Returns the actual IPv4 egress address observed by the IP check endpoint, or null. Never throws for network errors.</summary>
    Task<string?> TryGetPublicIpAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Reads the public IPv4 address through a fresh, proxy-free connection so a stale keep-alive
/// socket from before the tunnel started can never report the old address.
/// </summary>
public sealed class PublicIpService : IPublicIpService
{
    private readonly string _url;

    public PublicIpService(string url)
    {
        _url = (url ?? string.Empty).Trim();
    }

    public static bool IsValidIpCheckUrl(string? url)
    {
        if (!Uri.TryCreate((url ?? string.Empty).Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.Scheme == Uri.UriSchemeHttps ||
               (uri.Scheme == Uri.UriSchemeHttp && (uri.IsLoopback || string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase)));
    }

    public async Task<string?> TryGetPublicIpAsync(CancellationToken cancellationToken = default)
    {
        if (!IsValidIpCheckUrl(_url))
        {
            return null;
        }

        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(4),
                PooledConnectionLifetime = TimeSpan.Zero,
                AutomaticDecompression = DecompressionMethods.All
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
            using var request = new HttpRequestMessage(HttpMethod.Get, _url);
            request.Headers.ConnectionClose = true;
            request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };
            request.Headers.UserAgent.ParseAdd($"SUZ-VPN/{SuzVpnConstants.Version}");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (text.Length > 4096)
            {
                text = text[..4096];
            }

            return ParsePublicIpv4(text);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or IOException)
        {
            return null;
        }
    }

    public static string? ParsePublicIpv4(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var candidate = text.Trim();
        if (candidate.StartsWith('{'))
        {
            try
            {
                using var document = JsonDocument.Parse(candidate);
                if (document.RootElement.ValueKind != JsonValueKind.Object ||
                    !document.RootElement.TryGetProperty("ip", out var ipElement) ||
                    ipElement.ValueKind != JsonValueKind.String)
                {
                    return null;
                }

                candidate = (ipElement.GetString() ?? string.Empty).Trim();
            }
            catch (JsonException)
            {
                return null;
            }
        }

        candidate = candidate.Trim('"', '\'', ' ', '\r', '\n', '\t');
        return IPAddress.TryParse(candidate, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork
            ? ip.ToString()
            : null;
    }
}
