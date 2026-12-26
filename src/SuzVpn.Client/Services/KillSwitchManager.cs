using System.Net;
using System.Net.Sockets;
using System.Text;
using SuzVpn.Core.Logging;

namespace SuzVpn.Client.Services;

public sealed class KillSwitchOperationException : Exception
{
    public KillSwitchOperationException(string message) : base(message)
    {
    }
}

public sealed record FirewallApplyRequest(
    string TunnelAlias,
    string TunnelAddressCidr,
    string WireGuardExePath,
    IReadOnlyList<string> EndpointIps,
    IReadOnlyList<string> ProtectedIps,
    IReadOnlyList<string> DnsServers);

public sealed record FirewallEnableResult(bool Success, string? ErrorMessage);

public sealed record FirewallDisableResult(bool Success, IReadOnlyList<string> Errors);

public interface IKillSwitchManager
{
    /// <summary>Captures the current ActiveStore outbound defaults so they can be restored without touching persistent policy.</summary>
    Task<IReadOnlyList<FirewallProfileBackup>> CaptureProfilesAsync(CancellationToken cancellationToken = default);

    /// <summary>Creates the interface/address/program/endpoint/RDP/DNS allow rules and sets outbound default action to Block on all profiles (ActiveStore only).</summary>
    Task<FirewallEnableResult> EnableAsync(FirewallApplyRequest request, CancellationToken cancellationToken = default);

    /// <summary>Removes only the 'SUZ VPN Kill Switch' rule group and restores the supplied ActiveStore outbound defaults. Passing null removes rules only.</summary>
    Task<FirewallDisableResult> DisableAsync(IReadOnlyList<FirewallProfileBackup>? profiles, CancellationToken cancellationToken = default);
}

/// <summary>
/// RDP-aware Windows Firewall kill switch built on the volatile ActiveStore:
/// a crash or reboot automatically removes the changes, so the machine can never be locked out
/// permanently. While active it adds explicit allow rules (tunnel adapter/address, WireGuard itself,
/// VPN endpoint, protected RDP/management peers, tunnel DNS, DHCP, loopback) and sets the profile
/// default outbound action to Block. Pre-existing Allow rules in ActiveStore still take precedence,
/// so this is a default-block layer, not an airtight WFP kill switch.
/// </summary>
public sealed class WindowsKillSwitchManager : IKillSwitchManager
{
    public const string RuleGroup = "SUZ VPN Kill Switch";
    private static readonly string[] ProfileNames = { "Domain", "Private", "Public" };
    private readonly IClientLogger _logger;

    public WindowsKillSwitchManager(IClientLogger logger)
    {
        _logger = logger;
    }

    public async Task<IReadOnlyList<FirewallProfileBackup>> CaptureProfilesAsync(CancellationToken cancellationToken = default)
    {
        const string script = """
            $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
              [pscustomobject]@{
                n = [string]$_.Name
                e = [string]$_.Enabled
                i = [string]$_.DefaultInboundAction
                o = [string]$_.DefaultOutboundAction
              }
            })
            [pscustomobject]@{ ok = $true; profiles = @($profiles) } | ConvertTo-Json -Depth 4 -Compress
            """;

        var result = await ProcessRunner.RunPowerShellAsync(script, TimeSpan.FromSeconds(12), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            throw new KillSwitchOperationException("Không đọc được cấu hình Windows Firewall hiện tại.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (!ScriptJson.TryGetBool(root, "ok", out var ok) || !ok)
            {
                throw new KillSwitchOperationException("Không đọc được cấu hình Windows Firewall hiện tại.");
            }

            var profiles = new List<FirewallProfileBackup>();
            foreach (var item in ScriptJson.EnumerateArray(root, "profiles"))
            {
                if (item.ValueKind != System.Text.Json.JsonValueKind.Object)
                {
                    continue;
                }

                profiles.Add(new FirewallProfileBackup
                {
                    Name = ScriptJson.GetString(item, "n") ?? string.Empty,
                    Enabled = ScriptJson.GetString(item, "e") ?? "True",
                    DefaultInboundAction = ScriptJson.GetString(item, "i") ?? "Block",
                    DefaultOutboundAction = ScriptJson.GetString(item, "o") ?? "Allow"
                });
            }

            if (profiles.Count == 0)
            {
                throw new KillSwitchOperationException("Không đọc được hồ sơ Windows Firewall.");
            }

            return profiles;
        }
    }

    public async Task<FirewallEnableResult> EnableAsync(FirewallApplyRequest request, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.TunnelAlias) || request.TunnelAlias.Length > 64)
        {
            return new FirewallEnableResult(false, "Tên tunnel không hợp lệ cho Kill Switch.");
        }

        if (!TryNormalizeHostCidr(request.TunnelAddressCidr, out var tunnelAddressCidr))
        {
            return new FirewallEnableResult(false, "Địa chỉ tunnel không hợp lệ cho Kill Switch.");
        }

        if (string.IsNullOrWhiteSpace(request.WireGuardExePath) || !File.Exists(request.WireGuardExePath))
        {
            return new FirewallEnableResult(false, "Không tìm thấy wireguard.exe để tạo quy tắc Kill Switch.");
        }

        if (!TryNormalizeIps(request.EndpointIps, out var endpointIps, out var hasInvalidEndpoint) || hasInvalidEndpoint || endpointIps.Count == 0)
        {
            return new FirewallEnableResult(false, "IP endpoint không hợp lệ cho Kill Switch.");
        }

        if (!TryNormalizeIps(request.ProtectedIps, out var protectedIps, out var hasInvalidProtected) || hasInvalidProtected)
        {
            return new FirewallEnableResult(false, "IP cần bảo vệ không hợp lệ cho Kill Switch.");
        }

        if (!TryNormalizeIps(request.DnsServers, out var dnsServers, out var hasInvalidDns) || hasInvalidDns || dnsServers.Count == 0)
        {
            return new FirewallEnableResult(false, "DNS của tunnel không hợp lệ cho Kill Switch.");
        }

        var group = PowerShellText.Quote(RuleGroup);
        var script = new StringBuilder();
        script.AppendLine("try {");
        script.AppendLine($"  Get-NetFirewallRule -Group {group} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule -Confirm:$false -ErrorAction SilentlyContinue");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - Tunnel Interface' -Description 'Allow traffic egressing the SUZ VPN tunnel adapter' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -InterfaceAlias {PowerShellText.Quote(request.TunnelAlias)} -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - Tunnel Address' -Description 'Allow traffic sourced from the tunnel address' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -LocalAddress {PowerShellText.Quote(tunnelAddressCidr)} -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - WireGuard Program' -Description 'Allow the official WireGuard client to reach the VPN endpoint' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -Program {PowerShellText.Quote(request.WireGuardExePath)} -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - VPN Endpoint' -Description 'Allow encrypted WireGuard transport to the VPN endpoint' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -RemoteAddress {JoinAddresses(endpointIps)} -ErrorAction Stop | Out-Null");

        if (protectedIps.Count > 0)
        {
            script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - Protected Peers' -Description 'Allow bypass-routed RDP and management peers' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -RemoteAddress {JoinAddresses(protectedIps)} -ErrorAction Stop | Out-Null");
        }

        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - DNS UDP' -Description 'Allow DNS queries to tunnel resolvers' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -RemoteAddress {JoinAddresses(dnsServers)} -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - DNS TCP' -Description 'Allow DNS over TCP to tunnel resolvers' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -Protocol TCP -RemotePort 53 -RemoteAddress {JoinAddresses(dnsServers)} -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - DHCP' -Description 'Allow DHCP renewals on the physical network' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -ErrorAction Stop | Out-Null");
        script.AppendLine($"  New-NetFirewallRule -DisplayName 'SUZ VPN KS - Loopback' -Description 'Allow local loopback traffic' -Group {group} -PolicyStore ActiveStore -Enabled True -Profile Any -Direction Outbound -Action Allow -RemoteAddress 127.0.0.0/8 -ErrorAction Stop | Out-Null");
        script.AppendLine("  Set-NetFirewallProfile -PolicyStore ActiveStore -Name 'Domain','Private','Public' -DefaultOutboundAction Block -ErrorAction Stop");
        script.AppendLine("  [pscustomobject]@{ ok = $true; error = '' } | ConvertTo-Json -Compress");
        script.AppendLine("} catch {");
        script.AppendLine("  [pscustomobject]@{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress");
        script.AppendLine("}");

        var result = await ProcessRunner.RunPowerShellAsync(script.ToString(), TimeSpan.FromSeconds(25), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            _logger.Error("Kill Switch: PowerShell không trả về kết quả hợp lệ khi bật.");
            return new FirewallEnableResult(false, "Không áp dụng được quy tắc Kill Switch qua Windows Firewall.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (ScriptJson.TryGetBool(root, "ok", out var ok) && ok)
            {
                return new FirewallEnableResult(true, null);
            }

            var error = ScriptJson.GetString(root, "error");
            var summary = Sanitize(string.IsNullOrWhiteSpace(error) ? "Windows Firewall từ chối quy tắc Kill Switch." : error);
            _logger.Error($"Kill Switch: không bật được: {summary}");
            return new FirewallEnableResult(false, summary);
        }
    }

    public async Task<FirewallDisableResult> DisableAsync(IReadOnlyList<FirewallProfileBackup>? profiles, CancellationToken cancellationToken = default)
    {
        var group = PowerShellText.Quote(RuleGroup);
        var script = new StringBuilder();
        script.AppendLine("$errors = @()");
        script.AppendLine($"try {{ Get-NetFirewallRule -Group {group} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule -Confirm:$false -ErrorAction Stop }} catch {{ $errors += ('remove rules: ' + [string]$_.Exception.Message) }}");

        if (profiles is not null)
        {
            foreach (var profile in profiles)
            {
                if (!IsKnownProfile(profile.Name))
                {
                    continue;
                }

                var scene = string.Equals(profile.Name, "Domain", StringComparison.OrdinalIgnoreCase) ? "Domain"
                    : string.Equals(profile.Name, "Private", StringComparison.OrdinalIgnoreCase) ? "Private" : "Public";
                var profileLiteral = PowerShellText.Quote(scene);
                var errorPrefix = PowerShellText.Quote(scene + ": ");
                var enabledFlag = string.Equals(profile.Enabled, "True", StringComparison.OrdinalIgnoreCase) ? "$true" : "$false";
                var inboundAction = string.Equals(profile.DefaultInboundAction, "Allow", StringComparison.OrdinalIgnoreCase) ? "Allow" : "Block";
                var restoredAction = string.Equals(profile.DefaultOutboundAction, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow";
                script.AppendLine($"try {{ Set-NetFirewallProfile -PolicyStore ActiveStore -Name {profileLiteral} -Enabled {enabledFlag} -DefaultInboundAction {inboundAction} -DefaultOutboundAction {restoredAction} -ErrorAction Stop }} catch {{ $errors += ({errorPrefix} + [string]$_.Exception.Message) }}");
            }
        }

        script.AppendLine("[pscustomobject]@{ ok = ($errors.Count -eq 0); errors = @($errors) } | ConvertTo-Json -Depth 4 -Compress");

        var result = await ProcessRunner.RunPowerShellAsync(script.ToString(), TimeSpan.FromSeconds(25), cancellationToken).ConfigureAwait(false);
        if (!result.Success || !ScriptJson.TryParse(result.StandardOutput, out var document) || document is null)
        {
            _logger.Error("Kill Switch: PowerShell không trả về kết quả hợp lệ khi tắt.");
            return new FirewallDisableResult(false, new[] { "Không gỡ được quy tắc Kill Switch qua Windows Firewall." });
        }

        using (document)
        {
            var root = document.RootElement;
            var errors = new List<string>();
            foreach (var item in ScriptJson.EnumerateArray(root, "errors"))
            {
                if (item.ValueKind == System.Text.Json.JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                {
                    errors.Add(Sanitize(item.GetString()!));
                }
            }

            var ok = ScriptJson.TryGetBool(root, "ok", out var parsedOk) && parsedOk && errors.Count == 0;
            return new FirewallDisableResult(ok, errors);
        }
    }

    private static bool TryNormalizeHostCidr(string? value, out string normalized)
    {
        normalized = string.Empty;
        var text = (value ?? string.Empty).Trim();
        if (text.Length == 0 || text.Contains('/'))
        {
            return false;
        }

        if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        normalized = ip + "/32";
        return true;
    }

    private static bool TryNormalizeIps(IReadOnlyList<string>? values, out List<string> normalized, out bool hasInvalid)
    {
        normalized = new List<string>();
        hasInvalid = false;
        if (values is null)
        {
            return true;
        }

        foreach (var raw in values)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (!IPAddress.TryParse(raw.Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            {
                hasInvalid = true;
                continue;
            }

            var text = ip.ToString();
            if (!normalized.Contains(text, StringComparer.Ordinal))
            {
                normalized.Add(text);
            }
        }

        return true;
    }

    private static string JoinAddresses(IEnumerable<string> addresses)
    {
        return string.Join(",", addresses.Select(PowerShellText.Quote));
    }

    private static bool IsKnownProfile(string? name)
    {
        return ProfileNames.Any(p => string.Equals(p, name, StringComparison.OrdinalIgnoreCase));
    }

    private static string Sanitize(string text)
    {
        if (text.Length > 300)
        {
            text = text[..300];
        }

        return text.Replace('\r', ' ').Replace('\n', ' ');
    }
}
