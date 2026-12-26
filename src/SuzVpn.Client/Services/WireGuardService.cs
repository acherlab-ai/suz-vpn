using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using SuzVpn.Core;
using SuzVpn.Core.Logging;

namespace SuzVpn.Client.Services;

public sealed record WireGuardInstallation(bool IsInstalled, string? WireGuardExe, string? WgExe, string? Directory, string Message);

public sealed record TunnelStatus(
    bool ServiceExists,
    bool Running,
    string StateText,
    long? LatestHandshakeUnix,
    long RxBytes,
    long TxBytes,
    string? Error)
{
    public bool HasRecentHandshake(DateTimeOffset now, TimeSpan maxAge)
    {
        if (LatestHandshakeUnix is not > 0)
        {
            return false;
        }

        DateTimeOffset at;
        try
        {
            at = DateTimeOffset.FromUnixTimeSeconds(LatestHandshakeUnix.Value);
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        var age = now - at;
        return age >= TimeSpan.FromMinutes(-5) && age <= maxAge;
    }
}

public interface IWireGuardService
{
    WireGuardInstallation DetectInstallation(string? overrideDirectory);

    /// <summary>Writes the tunnel configuration with an ACL restricted to SYSTEM and Administrators.</summary>
    Task<OperationResult> WriteConfigAsync(string configPath, string configText, CancellationToken cancellationToken = default);

    Task<OperationResult> StartTunnelAsync(WireGuardInstallation installation, string configPath, CancellationToken cancellationToken = default);

    Task<OperationResult> StopTunnelAsync(WireGuardInstallation? installation = null, CancellationToken cancellationToken = default);

    Task<TunnelStatus> QueryStatusAsync(string clientPublicKey, WireGuardInstallation? installation = null, CancellationToken cancellationToken = default);

    Task<bool> ServiceExistsAsync(CancellationToken cancellationToken = default);

    OperationResult DeleteConfigFile(string configPath);
}

/// <summary>
/// Drives the official WireGuard for Windows client (wireguard.exe / wg.exe). The SUZ VPN client
/// never re-implements the WireGuard datapath; it only configures the official tunnel service.
/// </summary>
public sealed class WireGuardWindowsService : IWireGuardService
{
    private readonly AppPaths _paths;
    private readonly IClientLogger _logger;

    public WireGuardWindowsService(AppPaths paths, IClientLogger logger)
    {
        _paths = paths;
        _logger = logger;
    }

    public WireGuardInstallation DetectInstallation(string? overrideDirectory)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(overrideDirectory))
        {
            candidates.Add(overrideDirectory.Trim());
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var programW6432 = Environment.GetEnvironmentVariable("ProgramW6432");
        foreach (var root in new[] { programFiles, programFilesX86, programW6432 })
        {
            if (!string.IsNullOrWhiteSpace(root))
            {
                candidates.Add(Path.Combine(root, "WireGuard"));
            }
        }

        foreach (var candidate in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (string.IsNullOrWhiteSpace(candidate))
                {
                    continue;
                }

                var wireguardExe = Path.Combine(candidate, "wireguard.exe");
                var wgExe = Path.Combine(candidate, "wg.exe");
                if (File.Exists(wireguardExe) && File.Exists(wgExe))
                {
                    return new WireGuardInstallation(true, wireguardExe, wgExe, candidate, "Đã tìm thấy WireGuard.");
                }
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                // Try the next candidate.
            }
        }

        return new WireGuardInstallation(
            false,
            null,
            null,
            null,
            "Chưa tìm thấy WireGuard cho Windows (wireguard.exe và wg.exe). Hãy cài bản chính thức từ wireguard.com hoặc chỉ định thư mục trong Cài đặt.");
    }

    public async Task<OperationResult> WriteConfigAsync(string configPath, string configText, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(configText))
        {
            return OperationResult.Fail("Cấu hình tunnel rỗng.");
        }

        var directory = Path.GetDirectoryName(configPath);
        if (string.IsNullOrWhiteSpace(directory))
        {
            return OperationResult.Fail("Đường dẫn cấu hình tunnel không hợp lệ.");
        }

        try
        {
            Directory.CreateDirectory(directory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return OperationResult.Fail("Không tạo được thư mục cấu hình tunnel.");
        }

        // The containing directory must be private before a private key is written to disk.
        var directoryAcl = await RestrictAclAsync(directory, isDirectory: true, cancellationToken).ConfigureAwait(false);
        if (!directoryAcl.Success)
        {
            _logger.Error("Không giới hạn được quyền truy cập thư mục tunnel; hủy ghi cấu hình.");
            return OperationResult.Fail("Không bảo vệ được thư mục cấu hình tunnel bằng ACL.");
        }

        try
        {
            var bytes = new UTF8Encoding(false).GetBytes(configText);
            await File.WriteAllBytesAsync(configPath, bytes, cancellationToken).ConfigureAwait(false);

            var fileAcl = await RestrictAclAsync(configPath, isDirectory: false, cancellationToken).ConfigureAwait(false);
            if (!fileAcl.Success)
            {
                TryDelete(configPath);
                _logger.Error("Không giới hạn được quyền truy cập tệp cấu hình tunnel; đã xóa tệp.");
                return OperationResult.Fail("Không bảo vệ được tệp cấu hình tunnel bằng ACL.");
            }

            return OperationResult.Ok;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Never include config content or key material in errors or logs.
            TryDelete(configPath);
            _logger.Error($"Không ghi được cấu hình tunnel: {ex.GetType().Name}.");
            return OperationResult.Fail("Không ghi được tệp cấu hình WireGuard.");
        }
    }

    public async Task<OperationResult> StartTunnelAsync(WireGuardInstallation installation, string configPath, CancellationToken cancellationToken = default)
    {
        if (!installation.IsInstalled)
        {
            return OperationResult.Fail(installation.Message);
        }

        var tunnelName = SuzVpnConstants.TunnelName;
        if (await ServiceExistsAsync(cancellationToken).ConfigureAwait(false))
        {
            var stopped = await StopTunnelAsync(installation, cancellationToken).ConfigureAwait(false);
            if (!stopped.Success)
            {
                return OperationResult.Fail("Không gỡ được tunnel cũ trước khi tạo tunnel mới.");
            }
        }

        var install = await ProcessRunner.RunAsync(
            installation.WireGuardExe!,
            new[] { "/installtunnelservice", configPath },
            TimeSpan.FromSeconds(30),
            cancellationToken).ConfigureAwait(false);

        if (!install.Success)
        {
            var detail = install.TimedOut ? "hết thời gian chờ" : $"mã thoát {install.ExitCode}";
            _logger.Error($"wireguard.exe /installtunnelservice thất bại ({detail}).");
            return OperationResult.Fail($"Không cài đặt được tunnel service WireGuard ({detail}). Hãy kiểm tra WireGuard đã được cài đúng và chạy với quyền Administrator.");
        }

        // /installtunnelservice returns once the service is registered; wait for it to reach Running.
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
        string lastState = "UNKNOWN";
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var status = await QueryServiceStateAsync(cancellationToken).ConfigureAwait(false);
            lastState = status.StateText;
            if (status.Exists && status.Running)
            {
                _logger.Info($"WireGuard tunnel service '{tunnelName}' đang chạy.");
                return OperationResult.Ok;
            }

            if (!status.Exists && DateTimeOffset.UtcNow > deadline - TimeSpan.FromSeconds(6))
            {
                break;
            }

            await Task.Delay(400, cancellationToken).ConfigureAwait(false);
        }

        return OperationResult.Fail($"WireGuard tunnel service không ở trạng thái Running (trạng thái: {lastState}).");
    }

    public async Task<OperationResult> StopTunnelAsync(WireGuardInstallation? installation = null, CancellationToken cancellationToken = default)
    {
        if (!await ServiceExistsAsync(cancellationToken).ConfigureAwait(false))
        {
            return OperationResult.Ok;
        }

        installation ??= DetectInstallation(null);
        if (!installation.IsInstalled)
        {
            return OperationResult.Fail("Không tìm thấy wireguard.exe để gỡ tunnel service.");
        }

        var uninstall = await ProcessRunner.RunAsync(
            installation.WireGuardExe!,
            new[] { "/uninstalltunnelservice", SuzVpnConstants.TunnelName },
            TimeSpan.FromSeconds(25),
            cancellationToken).ConfigureAwait(false);

        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var state = await QueryServiceStateAsync(cancellationToken).ConfigureAwait(false);
            if (!state.Exists)
            {
                return OperationResult.Ok;
            }

            await Task.Delay(400, cancellationToken).ConfigureAwait(false);
        }

        var detail = uninstall.TimedOut ? "hết thời gian chờ" : $"mã thoát {uninstall.ExitCode}";
        _logger.Error($"Không gỡ được WireGuard tunnel service ({detail}).");
        return OperationResult.Fail("Không ngắt được WireGuard tunnel service.");
    }

    public async Task<bool> ServiceExistsAsync(CancellationToken cancellationToken = default)
    {
        var state = await QueryServiceStateAsync(cancellationToken).ConfigureAwait(false);
        return state.Exists;
    }

    public async Task<TunnelStatus> QueryStatusAsync(string clientPublicKey, WireGuardInstallation? installation = null, CancellationToken cancellationToken = default)
    {
        var service = await QueryServiceStateAsync(cancellationToken).ConfigureAwait(false);
        if (!service.Exists)
        {
            return new TunnelStatus(false, false, "NOT_INSTALLED", null, 0, 0, "Tunnel service chưa được cài đặt.");
        }

        if (!service.Running)
        {
            return new TunnelStatus(true, false, service.StateText, null, 0, 0, $"Tunnel service không chạy (trạng thái: {service.StateText}).");
        }

        installation ??= DetectInstallation(null);
        if (!installation.IsInstalled)
        {
            return new TunnelStatus(true, true, service.StateText, null, 0, 0, "Không tìm thấy wg.exe.");
        }

        var handshakeResult = await ProcessRunner.RunAsync(
            installation.WgExe!,
            new[] { "show", SuzVpnConstants.TunnelName, "latest-handshakes" },
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(false);
        if (!handshakeResult.Success)
        {
            return new TunnelStatus(true, true, service.StateText, null, 0, 0, "wg show latest-handshakes thất bại.");
        }

        var transferResult = await ProcessRunner.RunAsync(
            installation.WgExe!,
            new[] { "show", SuzVpnConstants.TunnelName, "transfer" },
            TimeSpan.FromSeconds(5),
            cancellationToken).ConfigureAwait(false);
        if (!transferResult.Success)
        {
            return new TunnelStatus(true, true, service.StateText, null, 0, 0, "wg show transfer thất bại.");
        }

        long? handshake = ParseHandshake(handshakeResult.StandardOutput, clientPublicKey);
        var (rx, tx) = ParseTransfer(transferResult.StandardOutput, clientPublicKey);
        return new TunnelStatus(true, true, service.StateText, handshake, rx, tx, null);
    }

    public OperationResult DeleteConfigFile(string configPath)
    {
        try
        {
            if (File.Exists(configPath))
            {
                File.Delete(configPath);
            }

            return OperationResult.Ok;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Error($"Không xóa được tệp cấu hình tunnel: {ex.GetType().Name}.");
            return OperationResult.Fail("Không xóa được tệp cấu hình tunnel chứa khóa riêng.");
        }
    }

    private async Task<(bool Exists, bool Running, string StateText)> QueryServiceStateAsync(CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunAsync(
            "sc.exe",
            new[] { "query", _paths.TunnelServiceName },
            TimeSpan.FromSeconds(6),
            cancellationToken).ConfigureAwait(false);

        if (!result.Started)
        {
            return (false, false, "SC_UNAVAILABLE");
        }

        // sc.exe exits with 1060 when the service does not exist.
        if (result.ExitCode == 1060)
        {
            return (false, false, "NOT_INSTALLED");
        }

        if (result.ExitCode != 0)
        {
            return (false, false, "UNKNOWN");
        }

        var match = Regex.Match(result.StandardOutput, @"STATE\s*:\s*(\d+)", RegexOptions.CultureInvariant);
        if (!match.Success || !int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var code))
        {
            return (true, false, "UNKNOWN");
        }

        var text = code switch
        {
            1 => "STOPPED",
            2 => "START_PENDING",
            3 => "STOP_PENDING",
            4 => "RUNNING",
            5 => "CONTINUE_PENDING",
            6 => "PAUSE_PENDING",
            7 => "PAUSED",
            _ => code.ToString(CultureInfo.InvariantCulture)
        };
        return (true, code == 4, text);
    }

    private async Task<OperationResult> RestrictAclAsync(string path, bool isDirectory, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return OperationResult.Ok;
        }

        var inheritancePermission = isDirectory ? "(OI)(CI)F" : "(F)";
        var arguments = new List<string>
        {
            path,
            "/inheritance:r",
            "/grant:r",
            $"*S-1-5-18:{inheritancePermission}",     // LocalSystem
            "/grant:r",
            $"*S-1-5-32-544:{inheritancePermission}", // Administrators
            "/Q"
        };

        var result = await ProcessRunner.RunAsync("icacls.exe", arguments, TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        return result.Success ? OperationResult.Ok : OperationResult.Fail("icacls thất bại.");
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best effort.
        }
    }

    private static long? ParseHandshake(string stdout, string clientPublicKey)
    {
        foreach (var line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = line.Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2)
            {
                continue;
            }

            if (!string.IsNullOrEmpty(clientPublicKey) && !string.Equals(fields[0], clientPublicKey, StringComparison.Ordinal))
            {
                continue;
            }

            if (long.TryParse(fields[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var unix))
            {
                return unix > 0 ? unix : null;
            }
        }

        return null;
    }

    private static (long Rx, long Tx) ParseTransfer(string stdout, string clientPublicKey)
    {
        foreach (var line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = line.Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 3)
            {
                continue;
            }

            if (!string.IsNullOrEmpty(clientPublicKey) && !string.Equals(fields[0], clientPublicKey, StringComparison.Ordinal))
            {
                continue;
            }

            if (long.TryParse(fields[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var rx) &&
                long.TryParse(fields[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var tx))
            {
                return (Math.Max(0, rx), Math.Max(0, tx));
            }
        }

        return (0, 0);
    }
}
