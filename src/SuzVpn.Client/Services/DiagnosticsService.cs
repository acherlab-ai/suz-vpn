using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using SuzVpn.Core;

namespace SuzVpn.Client.Services;

public sealed record SpeedTestResult(
    double DownloadBytesPerSecond,
    double UploadBytesPerSecond,
    long DownloadBytes,
    long UploadBytes);

public interface IDiagnosticsService
{
    /// <summary>Real ICMP round-trip time in milliseconds, or null when the target does not answer.</summary>
    Task<long?> PingAsync(string target, CancellationToken cancellationToken = default);

    /// <summary>Real throughput measured by transferring bytes through the active tunnel, or null on failure.</summary>
    Task<SpeedTestResult?> MeasureSpeedAsync(CancellationToken cancellationToken = default);
}

public sealed class DiagnosticsService : IDiagnosticsService
{
    private const int DownloadBytes = 4_000_000;
    private const int UploadBytes = 1_000_000;
    private const string DownloadUrl = "https://speed.cloudflare.com/__down?bytes=" + "4000000";
    private const string UploadUrl = "https://speed.cloudflare.com/__up";

    public async Task<long?> PingAsync(string target, CancellationToken cancellationToken = default)
    {
        var host = (target ?? string.Empty).Trim();
        if (host.Length is 0 or > 253 || host.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-' or ':')))
        {
            return null;
        }

        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host, 3000).WaitAsync(TimeSpan.FromSeconds(4), cancellationToken).ConfigureAwait(false);
            if (reply.Status != IPStatus.Success)
            {
                return null;
            }

            return Math.Max(0, reply.RoundtripTime);
        }
        catch (Exception ex) when (ex is PingException or InvalidOperationException or TimeoutException or OperationCanceledException or IOException)
        {
            return null;
        }
    }

    public async Task<SpeedTestResult?> MeasureSpeedAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(5),
                PooledConnectionLifetime = TimeSpan.Zero
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(25) };

            // --- Download sample ---
            using var downRequest = new HttpRequestMessage(HttpMethod.Get, DownloadUrl);
            downRequest.Headers.ConnectionClose = true;
            downRequest.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };
            downRequest.Headers.UserAgent.ParseAdd($"SUZ-VPN/{SuzVpnConstants.Version}");
            using var downTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            downTimeout.CancelAfter(TimeSpan.FromSeconds(20));
            var stopwatch = Stopwatch.StartNew();
            using var downResponse = await client.SendAsync(downRequest, HttpCompletionOption.ResponseHeadersRead, downTimeout.Token).ConfigureAwait(false);
            if (!downResponse.IsSuccessStatusCode)
            {
                return null;
            }

            long downloadRead = 0;
            await using (var stream = await downResponse.Content.ReadAsStreamAsync(downTimeout.Token).ConfigureAwait(false))
            {
                var buffer = new byte[64 * 1024];
                int read;
                while ((read = await stream.ReadAsync(buffer, downTimeout.Token).ConfigureAwait(false)) > 0)
                {
                    downloadRead += read;
                    if (downloadRead > 64L * 1024 * 1024)
                    {
                        break;
                    }
                }
            }

            stopwatch.Stop();
            if (downloadRead < 64 * 1024 || stopwatch.Elapsed <= TimeSpan.Zero)
            {
                return null;
            }

            var downloadRate = downloadRead / stopwatch.Elapsed.TotalSeconds;

            // --- Upload sample ---
            var payload = RandomNumberGenerator.GetBytes(UploadBytes);
            using var upContent = new ByteArrayContent(payload);
            upContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var upRequest = new HttpRequestMessage(HttpMethod.Post, UploadUrl) { Content = upContent };
            upRequest.Headers.ConnectionClose = true;
            upRequest.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };
            upRequest.Headers.UserAgent.ParseAdd($"SUZ-VPN/{SuzVpnConstants.Version}");
            using var upTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            upTimeout.CancelAfter(TimeSpan.FromSeconds(20));
            stopwatch.Restart();
            using var upResponse = await client.SendAsync(upRequest, HttpCompletionOption.ResponseHeadersRead, upTimeout.Token).ConfigureAwait(false);
            stopwatch.Stop();
            if (!upResponse.IsSuccessStatusCode || stopwatch.Elapsed <= TimeSpan.Zero)
            {
                return null;
            }

            var uploadRate = UploadBytes / stopwatch.Elapsed.TotalSeconds;
            return new SpeedTestResult(downloadRate, uploadRate, downloadRead, UploadBytes);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or IOException)
        {
            return null;
        }
    }
}
