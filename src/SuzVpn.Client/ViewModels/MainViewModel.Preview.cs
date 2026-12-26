using SuzVpn.Core;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Models;
using SuzVpn.Client.Services;

namespace SuzVpn.Client.ViewModels;

public sealed partial class MainViewModel
{
    // ======================= Public UI helpers =======================

    public void ShowError(string message) => ShowNotification(message, NotificationKind.Error);

    public void ShowInfo(string message) => ShowNotification(message, NotificationKind.Info);

    public bool HasUncleanState => !_isPreview && (_runtimeState is not null || _phase == ClientPhase.Connected || _isRecovering || _expiryInProgress);

    /// <summary>Best-effort synchronous cleanup used only from App.OnExit after the normal close path was bypassed.</summary>
    public void EmergencyCleanupOnExit()
    {
        if (!HasUncleanState)
        {
            return;
        }

        try
        {
            Task.Run(async () => await CleanupLocalAsync("thoát khẩn cấp").ConfigureAwait(false))
                .Wait(TimeSpan.FromSeconds(14));
        }
        catch
        {
            // Next launch replays the write-ahead backup file.
        }
    }

    // ======================= Design-time / snapshot preview =======================
    // Preview state only drives bindings for screenshots; it never calls services, tunnels, firewall or credentials.

    public void LoadPreviewState(string scenario)
    {
        _isPreview = true;
        ActivityLog.Clear();
        _config = new AppConfig
        {
            BackendUrl = "https://vpn-api.suzlab.net",
            GitHubRepoUrl = "https://github.com/acherlab-ai/suz-vpn",
            ApiMode = ApiModes.Direct,
            KillSwitchEnabled = true
        };
        _wireGuard = new WireGuardInstallation(true, @"C:\Program Files\WireGuard\wireguard.exe", @"C:\Program Files\WireGuard\wg.exe", @"C:\Program Files\WireGuard", "Đã tìm thấy WireGuard.");
        _runtimeState = null;
        _session = null;
        _activeConnection = null;
        _killSwitchEnabled = true;
        _killSwitchLive = false;
        _rdpProtectedCount = 0;
        _bypassRouteCount = 0;
        _currentPublicIp = null;
        _pingMs = null;
        _downloadRate = 0;
        _uploadRate = 0;
        _lastRxBytes = 0;
        _lastTxBytes = 0;
        _jobStatus = null;
        _operationDetail = string.Empty;
        _sessionTransport = ApiModes.Direct;
        _notificationVisible = false;

        var now = DateTimeOffset.UtcNow;
        switch (scenario)
        {
            case "provisioning":
                _config.ApiMode = ApiModes.GitHub;
                _phase = ClientPhase.Provisioning;
                _jobStatus = GitHubRunStates.Queued;
                _operationDetail = "Đã gửi yêu cầu workflow_dispatch. Job đang xếp hàng...";
                AddPreviewLog(LogLevel.Info, $"SUZ VPN v{SuzVpnConstants.Version} đã khởi động.", 9);
                AddPreviewLog(LogLevel.Info, "Bắt đầu khởi tạo vốn: yêu cầu phiên VPN mới qua GitHub Actions.", 5);
                AddPreviewLog(LogLevel.Info, "[Queued] Đã gửi yêu cầu workflow_dispatch. Job đang xếp hàng...", 2);
                ShowNotification("Đang khởi tạo phiên qua GitHub Actions…", NotificationKind.Info);
                break;

            case "ready":
            {
                var session = CreatePreviewSession("103.176.88.24", now.AddHours(5).AddMinutes(59).AddSeconds(12), now, GitHubRunStates.Completed);
                _session = session;
                _config.ApiMode = ApiModes.GitHub;
                _sessionTransport = ApiModes.GitHub;
                _jobStatus = GitHubRunStates.Completed;
                _phase = ClientPhase.Ready;
                AddPreviewLog(LogLevel.Info, $"SUZ VPN v{SuzVpnConstants.Version} đã khởi động.", 14);
                AddPreviewLog(LogLevel.Info, "Bắt đầu khởi tạo vốn: yêu cầu phiên VPN mới qua GitHub Actions.", 10);
                AddPreviewLog(LogLevel.Info, "[Queued] Đã gửi yêu cầu workflow_dispatch. Job đang xếp hàng...", 9);
                AddPreviewLog(LogLevel.Info, "[In Progress] Workflow đang gọi backend (In Progress)...", 6);
                AddPreviewLog(LogLevel.Info, "[Completed] Workflow đã hoàn tất (Completed).", 3);
                AddPreviewLog(LogLevel.Info, $"Đã tạo phiên {session.Envelope.Session.Id} · IP thoát {session.Envelope.Session.ExitIp} · hạn 5 giờ 59 phút.", 3);
                AddPreviewLog(LogLevel.Info, $"GitHub Actions job: {GitHubRunStates.Completed} · Phiên đã active trên backend.", 3);
                ShowNotification("Đã khởi tạo vốn. Nhấn Kết nối để bật tunnel WireGuard.", NotificationKind.Success);
                break;
            }

            case "connected":
            case "rotating":
            case "disconnecting":
            {
                var session = CreatePreviewSession("103.176.88.24", now.AddHours(4).AddMinutes(37).AddSeconds(48), now, GitHubRunStates.Completed);
                _session = session;
                _config.ApiMode = ApiModes.GitHub;
                _sessionTransport = ApiModes.GitHub;
                _jobStatus = GitHubRunStates.Completed;
                _activeConnection = session.Envelope.Connection;
                _currentPublicIp = "103.176.88.24";
                _rdpProtectedCount = 1;
                _bypassRouteCount = 2;
                _downloadRate = 6_400_000;
                _uploadRate = 1_250_000;
                _pingMs = 24;
                _lastRxBytes = 128_450_000;
                _lastTxBytes = 14_820_000;
                _protectedIps = new List<string> { "198.51.100.20", "103.176.88.24" };
                _endpointIps = new List<string> { "103.176.88.24" };
                _runtimeState = new RuntimeState
                {
                    KillSwitchApplied = scenario != "disconnecting",
                    TunnelAlias = SuzVpnConstants.TunnelName,
                    ClientAddressCidr = "10.66.0.8/32",
                    DnsServers = new List<string> { "1.1.1.1", "1.0.0.1" },
                    ProtectedIps = _protectedIps.ToList(),
                    EndpointIps = _endpointIps.ToList(),
                    BypassRoutes = new List<RouteRecord>
                    {
                        new() { DestinationIp = "198.51.100.20", NextHop = "192.168.1.1", InterfaceIndex = 12, RouteMetric = 1 },
                        new() { DestinationIp = "103.176.88.24", NextHop = "192.168.1.1", InterfaceIndex = 12, RouteMetric = 1 }
                    }
                };
                AddPreviewLog(LogLevel.Info, $"SUZ VPN v{SuzVpnConstants.Version} đã khởi động.", 420);
                AddPreviewLog(LogLevel.Info, "Bắt đầu khởi tạo vốn: yêu cầu phiên VPN mới qua GitHub Actions.", 380);
                AddPreviewLog(LogLevel.Info, "[In Progress] Workflow đang gọi backend (In Progress)...", 366);
                AddPreviewLog(LogLevel.Info, "[Completed] Workflow đã hoàn tất (Completed).", 358);
                AddPreviewLog(LogLevel.Info, $"Đã tạo phiên {session.Envelope.Session.Id} · IP thoát 103.176.88.24 · hạn 6 giờ 0 phút.", 357);
                AddPreviewLog(LogLevel.Info, "Tuyến bypass /32 qua NIC vật lý: 2 mới, 0 đã có sẵn (RDP: 1, endpoint: 1, quản trị bổ sung: 0).", 352);
                AddPreviewLog(LogLevel.Info, "Đã kết nối WireGuard tới vpn-sg1.suzlab.net:51820 · handshake OK · IP công khai 103.176.88.24 khớp IP thoát phiên.", 350);
                AddPreviewLog(LogLevel.Info, "Kill Switch đang bật: Windows Firewall default outbound = Block (ActiveStore, tự gỡ khi thoát).", 350);
                AddPreviewLog(LogLevel.Info, "Đã kết nối an toàn. IP công khai: 103.176.88.24", 350);

                if (scenario == "rotating")
                {
                    _phase = ClientPhase.RotatingIp;
                    _operationDetail = "Phiên mới sẵn sàng (IP thoát dự kiến 103.176.88.57). Đang chuẩn bị thay tunnel…";
                    AddPreviewLog(LogLevel.Info, "Bắt đầu đổi IP: tạo phiên mới (loại trừ IP thoát 103.176.88.24) trước khi tháo tunnel hiện tại.", 2);
                    AddPreviewLog(LogLevel.Info, "Phiên mới ses_01JQ90F2M4T7Y8V6 · đã sẵn sàng với IP thoát dự kiến 103.176.88.57.", 1);
                    ShowNotification("Đang đổi IP…", NotificationKind.Info);
                }
                else if (scenario == "disconnecting")
                {
                    _phase = ClientPhase.Disconnecting;
                    _killSwitchLive = false;
                    AddPreviewLog(LogLevel.Info, "Đang ngắt kết nối tunnel (giữ phiên trên backend)…", 1);
                    ShowNotification("Đang ngắt kết nối…", NotificationKind.Info);
                }
                else
                {
                    _phase = ClientPhase.Connected;
                    _killSwitchLive = true;
                    ShowNotification("Đã kết nối an toàn. IP công khai: 103.176.88.24", NotificationKind.Success);
                }

                break;
            }

            case "error":
                _config.ApiMode = ApiModes.GitHub;
                _sessionTransport = ApiModes.GitHub;
                _jobStatus = GitHubRunStates.Failed;
                _phase = ClientPhase.Disconnected;
                AddPreviewLog(LogLevel.Info, $"SUZ VPN v{SuzVpnConstants.Version} đã khởi động.", 8);
                AddPreviewLog(LogLevel.Info, "Bắt đầu khởi tạo vốn: yêu cầu phiên VPN mới qua GitHub Actions.", 5);
                AddPreviewLog(LogLevel.Info, "[Queued] Đã gửi yêu cầu workflow_dispatch. Job đang xếp hàng...", 4);
                AddPreviewLog(LogLevel.Error, "Khởi tạo vốn thất bại: Hết thời gian chờ workflow GitHub Actions. Hãy kiểm tra tab Actions.", 1);
                ShowNotification("Không thể khởi tạo vốn: Hết thời gian chờ workflow GitHub Actions. Hãy kiểm tra tab Actions.", NotificationKind.Error);
                break;

            default:
                _phase = ClientPhase.Disconnected;
                AddPreviewLog(LogLevel.Info, $"SUZ VPN v{SuzVpnConstants.Version} đã khởi động.", 6);
                AddPreviewLog(LogLevel.Info, "Sẵn sàng. Nhấn Khởi tạo vốn để tạo phiên WireGuard mới trên VPS SUZ VPN.", 3);
                break;
        }

        NotifyStateChanged();
    }

    private void AddPreviewLog(LogLevel level, string message, int secondsAgo)
    {
        ActivityLog.Add(new ActivityLogItem(DateTimeOffset.Now.AddSeconds(-secondsAgo), level, message));
    }

    private ClientSessionContext CreatePreviewSession(string exitIp, DateTimeOffset expiresAt, DateTimeOffset serverNow, string jobStatus)
    {
        var privateKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());
        var publicKey = Convert.ToBase64String(Enumerable.Range(40, 32).Select(i => (byte)i).ToArray());
        var serverKey = Convert.ToBase64String(Enumerable.Range(80, 32).Select(i => (byte)i).ToArray());
        var psk = Convert.ToBase64String(Enumerable.Range(120, 32).Select(i => (byte)i).ToArray());
        var created = expiresAt.AddSeconds(-SuzVpnConstants.MaxSessionTtlSeconds);
        return new ClientSessionContext
        {
            Keys = new WireGuardKeyPair { PrivateKey = privateKey, PublicKey = publicKey },
            RequestId = "req_20261226_8f3a1c",
            JobStatus = jobStatus,
            ServerClockOffset = serverNow - DateTimeOffset.UtcNow,
            Envelope = new SessionEnvelope
            {
                ServerTime = serverNow,
                Session = new SessionInfo
                {
                    Id = "ses_01JQ8Z3K7M2X9V4T6R8W0Y2B5C",
                    RequestId = "req_20261226_8f3a1c",
                    Status = SessionStatuses.Active,
                    CreatedAt = created,
                    ExpiresAt = expiresAt,
                    TtlSeconds = SuzVpnConstants.MaxSessionTtlSeconds,
                    Label = "suz-vpn-windows",
                    ExitIp = exitIp,
                    ClientPublicKey = publicKey
                },
                Connection = new WireGuardConnectionInfo
                {
                    Protocol = SuzVpnConstants.Protocol,
                    Endpoint = "vpn-sg1.suzlab.net:51820",
                    ServerPublicKey = serverKey,
                    ClientAddress = "10.66.0.8/32",
                    AllowedIps = new List<string> { "0.0.0.0/1", "128.0.0.0/1" },
                    Dns = new List<string> { "1.1.1.1", "1.0.0.1" },
                    PresharedKey = psk,
                    Mtu = 1420,
                    PersistentKeepalive = 25
                }
            }
        };
    }
}
