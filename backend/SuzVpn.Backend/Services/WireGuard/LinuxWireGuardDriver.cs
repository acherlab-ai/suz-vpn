using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace SuzVpn.Backend.Services.WireGuard;

/// <summary>
/// Production WireGuard data-plane integration for a dedicated Linux interface (wg0).
/// Commands are executed with ArgumentList (no shell). Preshared keys are passed via a 0600 temp file
/// and never appear in process arguments or logs.
/// </summary>
public sealed class LinuxWireGuardDriver : IWireGuardDriver
{
    private const string AllowedIps = "0.0.0.0/1,128.0.0.0/1";
    private readonly BackendOptions _options;
    private readonly ILogger<LinuxWireGuardDriver> _logger;
    private readonly Dictionary<string, SessionRecord> _activePeers = new(StringComparer.Ordinal);
    private string _serverPublicKey = string.Empty;

    public LinuxWireGuardDriver(BackendOptions options, ILogger<LinuxWireGuardDriver> logger)
    {
        _options = options;
        _logger = logger;
    }

    public string Name => "linux";

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("LinuxWireGuardDriver requires Linux.");
        }

        EnsureExecutable("wg");
        EnsureExecutable("ip");
        EnsureExecutable("nft");
        _serverPublicKey = (await RunAsync("wg", new[] { "show", _options.WgInterface, "public-key" }, null, cancellationToken).ConfigureAwait(false)).Trim();
        if (!KeyMaterial.IsValidWireGuardKey(_serverPublicKey))
        {
            throw new InvalidOperationException("WireGuard interface did not return a valid public key.");
        }

        // Validate nftables and forwarding prerequisites early without logging any key material.
        var version = await RunAsync("nft", new[] { "--version" }, null, cancellationToken).ConfigureAwait(false);
        _logger.LogInformation("WireGuard driver initialized interface={Interface}; nft={Version}", _options.WgInterface, version.Trim());
    }

    public string GetServerPublicKey() => _serverPublicKey;

    public async Task SyncPeersAsync(IReadOnlyCollection<SessionRecord> activeSessions, CancellationToken cancellationToken)
    {
        var activeKeys = activeSessions.Select(s => s.ClientPublicKey).ToHashSet(StringComparer.Ordinal);
        var current = (await RunAsync("wg", new[] { "show", _options.WgInterface, "peers" }, null, cancellationToken).ConfigureAwait(false))
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (var peer in current.Where(p => !activeKeys.Contains(p)))
        {
            await RunAsync("wg", new[] { "set", _options.WgInterface, "peer", peer, "remove" }, null, cancellationToken).ConfigureAwait(false);
            _logger.LogInformation("Removed stale WireGuard peer during reconciliation.");
        }

        foreach (var session in activeSessions)
        {
            await ConfigurePeerAsync(session, cancellationToken).ConfigureAwait(false);
        }

        _activePeers.Clear();
        foreach (var session in activeSessions)
        {
            _activePeers[session.ClientPublicKey] = session;
        }

        await ApplyNftablesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task AddPeerAsync(SessionRecord session, CancellationToken cancellationToken)
    {
        await ConfigurePeerAsync(session, cancellationToken).ConfigureAwait(false);
        _activePeers[session.ClientPublicKey] = session;
        await ApplyNftablesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RemovePeerAsync(SessionRecord session, CancellationToken cancellationToken)
    {
        await RunAsync("wg", new[] { "set", _options.WgInterface, "peer", session.ClientPublicKey, "remove" }, null, cancellationToken).ConfigureAwait(false);
        await RunIgnoreErrorAsync("ip", new[] { "route", "del", $"{session.ClientAddress}/32", "dev", _options.WgInterface }, cancellationToken).ConfigureAwait(false);
        _activePeers.Remove(session.ClientPublicKey);
        await ApplyNftablesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> IsHealthyAsync(CancellationToken cancellationToken)
    {
        try
        {
            var output = await RunAsync("wg", new[] { "show", _options.WgInterface, "public-key" }, null, cancellationToken).ConfigureAwait(false);
            return string.Equals(output.Trim(), _serverPublicKey, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private async Task ConfigurePeerAsync(SessionRecord session, CancellationToken cancellationToken)
    {
        var pskPath = Path.Combine(Path.GetTempPath(), $"suz-vpn-psk-{Guid.NewGuid():N}.tmp");
        try
        {
            // Create the file already 0600 (UnixCreateMode) so the preshared key is never briefly world-readable.
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous
            };
            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            await using (var stream = new FileStream(pskPath, streamOptions))
            {
                var bytes = new UTF8Encoding(false).GetBytes(session.PresharedKey);
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            await RunAsync("wg", new[]
            {
                "set", _options.WgInterface,
                "peer", session.ClientPublicKey,
                "preshared-key", pskPath,
                "allowed-ips", $"{session.ClientAddress}/32"
            }, null, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                File.Delete(pskPath);
            }
            catch
            {
                // Best effort.
            }
        }

        await RunAsync("ip", new[]
        {
            "route", "replace", $"{session.ClientAddress}/32", "dev", _options.WgInterface
        }, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task ApplyNftablesAsync(CancellationToken cancellationToken)
    {
        // Rebuild only SUZ VPN's dedicated table atomically from the current active peer set.
        // No other nftables tables are touched.
        var builder = new StringBuilder();
        builder.AppendLine("table inet suz_vpn");
        builder.AppendLine("delete table inet suz_vpn");
        builder.AppendLine("table inet suz_vpn {");
        builder.AppendLine("  chain forward {");
        builder.AppendLine("    type filter hook forward priority filter; policy accept;");
        builder.AppendLine($"    iifname \"{_options.WgInterface}\" oifname \"{_options.WanInterface}\" accept");
        builder.AppendLine($"    iifname \"{_options.WanInterface}\" oifname \"{_options.WgInterface}\" ct state established,related accept");
        builder.AppendLine("  }");
        builder.AppendLine("  chain postrouting {");
        builder.AppendLine("    type nat hook postrouting priority srcnat; policy accept;");
        foreach (var session in _activePeers.Values)
        {
            builder.AppendLine($"    oifname \"{_options.WanInterface}\" ip saddr {session.ClientAddress} snat to {session.ExitIp}");
        }

        builder.AppendLine("  }");
        builder.AppendLine("}");

        await RunAsync("nft", new[] { "-f", "-" }, builder.ToString(), cancellationToken).ConfigureAwait(false);
    }

    private void EnsureExecutable(string name)
    {
        var found = false;
        var paths = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        foreach (var dir in paths)
        {
            if (File.Exists(Path.Combine(dir, name)))
            {
                found = true;
                break;
            }
        }

        if (!found)
        {
            throw new InvalidOperationException($"Required executable '{name}' was not found in PATH.");
        }
    }

    private async Task<string> RunIgnoreErrorAsync(string fileName, IEnumerable<string> args, CancellationToken cancellationToken)
    {
        try
        {
            return await RunAsync(fileName, args, null, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug("Ignored non-zero exit from {File}: {Message}", fileName, ex.Message);
            return string.Empty;
        }
    }

    private async Task<string> RunAsync(string fileName, IEnumerable<string> args, string? stdin, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }

        startInfo.Environment["LC_ALL"] = "C";

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
            {
                throw new InvalidOperationException($"Could not start {fileName}.");
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            throw new InvalidOperationException($"Could not start {fileName}.", ex);
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        if (stdin is not null)
        {
            await process.StandardInput.WriteAsync(stdin).ConfigureAwait(false);
            process.StandardInput.Close();
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore.
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            throw new TimeoutException($"Command '{fileName}' timed out.");
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        if (process.ExitCode != 0)
        {
            var safeError = stderr.Length > 500 ? stderr[..500] : stderr;
            safeError = safeError.Trim();
            throw new InvalidOperationException($"Command '{fileName}' exited with code {process.ExitCode.ToString(CultureInfo.InvariantCulture)}: {safeError}");
        }

        return stdout;
    }
}
