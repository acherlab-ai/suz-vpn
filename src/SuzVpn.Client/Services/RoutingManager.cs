using System.Globalization;
using System.Net;
using System.Text;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Networking;

namespace SuzVpn.Client.Services;

public sealed class RoutingOperationException : Exception
{
    public RoutingOperationException(string message) : base(message)
    {
    }
}

public sealed record RouteApplyResult(
    bool Success,
    IReadOnlyList<BypassRoute> Applied,
    IReadOnlyList<string> FailedDestinations,
    string? ErrorMessage);

public interface IRoutingManager
{
    Task<RouteSnapshot> CaptureRoutesAsync(CancellationToken cancellationToken = default);

    /// <summary>Returns remote IPv4 peers of established local TCP 3389 connections. Throws when it cannot be determined.</summary>
    Task<IReadOnlyList<string>> GetActiveRdpPeerAddressesAsync(CancellationToken cancellationToken = default);

    Task<RouteApplyResult> AddBypassRoutesAsync(IReadOnlyList<BypassRoute> routes, CancellationToken cancellationToken = default);

    Task<RouteApplyResult> RemoveBypassRoutesAsync(IReadOnlyList<BypassRoute> routes, CancellationToken cancellationToken = default);

    bool IsRemoteDesktopSession();
}

/// <summary>
/// Reads and changes the active IPv4 routing table through the NetTCPIP PowerShell module.
/// Only /32 host bypass routes are ever added, and only routes recorded by this client are removed.
/// </summary>
public sealed class WindowsRoutingManager : IRoutingManager
{
    private const string RouteMetric = "1";
    private readonly IClientLogger _logger;

    public WindowsRoutingManager(IClientLogger logger)
    {
        _logger = logger;
    }

    public async Task<RouteSnapshot> CaptureRoutesAsync(CancellationToken cancellationToken = default)
    {
        const string script = """
            $routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
              [pscustomobject]@{
                d = [string]$_.DestinationPrefix
                n = [string]$_.NextHop
                i = [int]$_.InterfaceIndex
                r = [int]$_.RouteMetric
                m = [int]$_.InterfaceMetric
              }
            })
            [pscustomobject]@{ ok = $true; routes = @($routes) } | ConvertTo-Json -Depth 4 -Compress
            """;

        var result = await ProcessRunner.RunPowerShellAsync(script, TimeSpan.FromSeconds(12), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            _logger.Error("Không đọc được bảng định tuyến IPv4 hiện tại.");
            throw new RoutingOperationException("Không đọc được bảng định tuyến IPv4 hiện tại. Hãy kiểm tra PowerShell và quyền Administrator.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (!ScriptJson.TryGetBool(root, "ok", out var ok) || !ok)
            {
                _logger.Error("Truy vấn bảng định tuyến thất bại.");
                throw new RoutingOperationException("Không đọc được bảng định tuyến IPv4 hiện tại.");
            }

            var entries = new List<RouteEntry>();
            foreach (var item in ScriptJson.EnumerateArray(root, "routes"))
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var destination = ScriptJson.GetString(item, "d") ?? string.Empty;
                var nextHop = ScriptJson.GetString(item, "n") ?? "0.0.0.0";
                var interfaceIndex = ScriptJson.GetInt(item, "i");
                var routeMetric = ScriptJson.GetInt(item, "r");
                var interfaceMetric = ScriptJson.GetInt(item, "m");
                if (destination.Length == 0)
                {
                    continue;
                }

                entries.Add(new RouteEntry(destination, nextHop, interfaceIndex, routeMetric, interfaceMetric));
            }

            return new RouteSnapshot(entries, DateTimeOffset.UtcNow);
        }
    }

    public async Task<IReadOnlyList<string>> GetActiveRdpPeerAddressesAsync(CancellationToken cancellationToken = default)
    {
        const string script = """
            $connections = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object {
                $_.LocalPort -eq 3389 -or $_.RemotePort -eq 3389
              } | ForEach-Object {
                [pscustomobject]@{
                  l = [string]$_.LocalAddress
                  lp = [int]$_.LocalPort
                  r = [string]$_.RemoteAddress
                  rp = [int]$_.RemotePort
                  s = [string]$_.State
                }
              })
            [pscustomobject]@{ ok = $true; connections = @($connections) } | ConvertTo-Json -Depth 4 -Compress
            """;

        var result = await ProcessRunner.RunPowerShellAsync(script, TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            _logger.Error("Không đọc được danh sách kết nối RDP hiện tại.");
            throw new RoutingOperationException("Không đọc được kết nối RDP hiện tại để bảo vệ. Đã hủy kết nối để tránh làm rớt RDP.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (!ScriptJson.TryGetBool(root, "ok", out var ok) || !ok)
            {
                _logger.Error("Truy vấn kết nối RDP thất bại.");
                throw new RoutingOperationException("Không đọc được kết nối RDP hiện tại để bảo vệ. Đã hủy kết nối để tránh làm rớt RDP.");
            }

            var connections = new List<TcpConnectionInfo>();
            foreach (var item in ScriptJson.EnumerateArray(root, "connections"))
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                connections.Add(new TcpConnectionInfo(
                    ScriptJson.GetString(item, "l") ?? string.Empty,
                    ScriptJson.GetInt(item, "lp"),
                    ScriptJson.GetString(item, "r") ?? string.Empty,
                    ScriptJson.GetInt(item, "rp"),
                    ScriptJson.GetString(item, "s") ?? string.Empty));
            }

            return RoutingPlanner.FindRdpPeerAddresses(connections);
        }
    }

    public async Task<RouteApplyResult> AddBypassRoutesAsync(IReadOnlyList<BypassRoute> routes, CancellationToken cancellationToken = default)
    {
        if (routes.Count == 0)
        {
            return new RouteApplyResult(true, Array.Empty<BypassRoute>(), Array.Empty<string>(), null);
        }

        if (!AllRoutesValid(routes, out var validationError))
        {
            return new RouteApplyResult(false, Array.Empty<BypassRoute>(), Array.Empty<string>(), validationError);
        }

        var script = new StringBuilder();
        script.AppendLine("$applied = @(); $failed = @()");
        foreach (var route in routes)
        {
            var destination = $"{route.DestinationIp}/32";
            var nextHop = string.IsNullOrWhiteSpace(route.NextHop) ? "0.0.0.0" : route.NextHop;
            script.AppendLine("try {");
            script.AppendLine(
                $"  New-NetRoute -DestinationPrefix {PowerShellText.Quote(destination)} -InterfaceIndex {route.InterfaceIndex.ToString(CultureInfo.InvariantCulture)} -NextHop {PowerShellText.Quote(nextHop)} -RouteMetric {RouteMetric} -PolicyStore ActiveStore -ErrorAction Stop | Out-Null");
            script.AppendLine($"  $applied += {PowerShellText.Quote(route.DestinationIp)}");
            script.AppendLine("} catch {");
            script.AppendLine($"  $failed += [pscustomobject]@{{ d = {PowerShellText.Quote(route.DestinationIp)}; e = [string]$_.Exception.Message }}");
            script.AppendLine("}");
        }

        script.AppendLine("[pscustomobject]@{ ok = $true; applied = @($applied); failed = @($failed) } | ConvertTo-Json -Depth 5 -Compress");

        return await ApplyCoreAsync(script.ToString(), routes, isAdd: true, cancellationToken).ConfigureAwait(false);
    }

    public async Task<RouteApplyResult> RemoveBypassRoutesAsync(IReadOnlyList<BypassRoute> routes, CancellationToken cancellationToken = default)
    {
        if (routes.Count == 0)
        {
            return new RouteApplyResult(true, Array.Empty<BypassRoute>(), Array.Empty<string>(), null);
        }

        if (!AllRoutesValid(routes, out var validationError))
        {
            return new RouteApplyResult(false, Array.Empty<BypassRoute>(), Array.Empty<string>(), validationError);
        }

        var script = new StringBuilder();
        script.AppendLine("$removed = @(); $failed = @()");
        foreach (var route in routes)
        {
            var destination = $"{route.DestinationIp}/32";
            var nextHop = string.IsNullOrWhiteSpace(route.NextHop) ? "0.0.0.0" : route.NextHop;
            script.AppendLine("try {");
            script.AppendLine(
                $"  $matches = @(Get-NetRoute -DestinationPrefix {PowerShellText.Quote(destination)} -InterfaceIndex {route.InterfaceIndex.ToString(CultureInfo.InvariantCulture)} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ [string]$_.NextHop -eq {PowerShellText.Quote(nextHop)} }})");
            script.AppendLine("  foreach ($m in $matches) { $m | Remove-NetRoute -Confirm:$false -ErrorAction Stop | Out-Null }");
            script.AppendLine($"  $removed += {PowerShellText.Quote(route.DestinationIp)}");
            script.AppendLine("} catch {");
            script.AppendLine($"  $failed += [pscustomobject]@{{ d = {PowerShellText.Quote(route.DestinationIp)}; e = [string]$_.Exception.Message }}");
            script.AppendLine("}");
        }

        script.AppendLine("[pscustomobject]@{ ok = $true; applied = @($removed); failed = @($failed) } | ConvertTo-Json -Depth 5 -Compress");

        return await ApplyCoreAsync(script.ToString(), routes, isAdd: false, cancellationToken).ConfigureAwait(false);
    }

    public bool IsRemoteDesktopSession()
    {
        var sessionName = Environment.GetEnvironmentVariable("SESSIONNAME");
        return !string.IsNullOrWhiteSpace(sessionName) &&
               sessionName.StartsWith("RDP-", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<RouteApplyResult> ApplyCoreAsync(string script, IReadOnlyList<BypassRoute> routes, bool isAdd, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunPowerShellAsync(script, TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            var action = isAdd ? "thêm" : "gỡ";
            _logger.Error($"Không {action} được tuyến bypass /32 (PowerShell không trả về kết quả hợp lệ).");
            if (isAdd)
            {
                // Pessimistic for additions: the caller must track every route as possibly added so it can be removed.
                return new RouteApplyResult(false, routes.ToArray(), Array.Empty<string>(), $"Không {action} được tuyến bypass /32 qua PowerShell.");
            }

            // Pessimistic for removals: keep tracking every route because it may still be present.
            return new RouteApplyResult(false, Array.Empty<BypassRoute>(), routes.Select(r => r.DestinationIp).ToArray(), $"Không {action} được tuyến bypass /32 qua PowerShell.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (!ScriptJson.TryGetBool(root, "ok", out var ok) || !ok)
            {
                return new RouteApplyResult(false, routes.ToArray(), Array.Empty<string>(), "PowerShell báo lỗi khi thay đổi bảng định tuyến.");
            }

            var appliedIps = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in ScriptJson.EnumerateArray(root, "applied"))
            {
                if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                {
                    appliedIps.Add(item.GetString()!);
                }
            }

            var applied = routes.Where(r => appliedIps.Contains(r.DestinationIp)).ToArray();
            var failed = new List<string>();
            string? firstError = null;
            foreach (var item in ScriptJson.EnumerateArray(root, "failed"))
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var destination = ScriptJson.GetString(item, "d") ?? string.Empty;
                var error = ScriptJson.GetString(item, "e");
                if (destination.Length > 0)
                {
                    failed.Add(destination);
                }

                firstError ??= error;
            }

            if (failed.Count > 0)
            {
                var action = isAdd ? "thêm" : "gỡ";
                var destinations = string.Join(", ", failed.Take(3));
                return new RouteApplyResult(false, applied, failed, $"Không {action} được tuyến /32 cho {destinations}{(failed.Count > 3 ? "…" : string.Empty)}.");
            }

            return new RouteApplyResult(true, applied, failed, null);
        }
    }

    private static bool AllRoutesValid(IReadOnlyList<BypassRoute> routes, out string? error)
    {
        foreach (var route in routes)
        {
            if (!IPAddress.TryParse(route.DestinationIp, out var destination) ||
                destination.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                error = "Địa chỉ IP của tuyến bypass không hợp lệ.";
                return false;
            }

            if (!IPAddress.TryParse(string.IsNullOrWhiteSpace(route.NextHop) ? "0.0.0.0" : route.NextHop, out var nextHop) ||
                nextHop.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                error = "Next hop của tuyến bypass không hợp lệ.";
                return false;
            }

            if (route.InterfaceIndex <= 0)
            {
                error = "Interface index của tuyến bypass không hợp lệ.";
                return false;
            }
        }

        error = null;
        return true;
    }
}
