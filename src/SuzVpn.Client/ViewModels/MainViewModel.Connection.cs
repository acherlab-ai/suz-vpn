using System.Net;
using System.Net.Sockets;
using System.Windows.Media;
using SuzVpn.Client.Services;
using SuzVpn.Core;
using SuzVpn.Core.Api;
using SuzVpn.Core.GitHub;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Models;
using SuzVpn.Core.Networking;
using SuzVpn.Core.Provisioning;
using SuzVpn.Core.Security;
using SuzVpn.Core.WireGuard;

namespace SuzVpn.Client.ViewModels;

public sealed partial class MainViewModel
{
    private const string KillSwitchGroup = WindowsKillSwitchManager.RuleGroup;

    private readonly List<string> _rdpPeers = new();
    private readonly Dictionary<string, string> _sessionBackendUrls = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _sessionTransports = new(StringComparer.Ordinal);
    private bool _isPreview;

    private sealed record LocalCleanupOutcome(bool Success, bool TunnelStopped, string? Error);

    // ======================= Ticker / monitoring =======================

    private void EnsureSessionTicker()
    {
        if (_isPreview)
        {
            return;
        }

        if (_session is not null || _runtimeState is not null || IsConnected)
        {
            if (!_ticker.IsEnabled)
            {
                _ticker.Start();
            }
        }
        else
        {
            _ticker.Stop();
        }
    }

    private async void OnTickerTick(object? sender, EventArgs e)
    {
        if (_tickBusy || _disposed)
        {
            return;
        }

        _tickBusy = true;
        try
        {
            await OnTickAsync().ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _services.Logger.Error("Lỗi bộ theo dõi phiên.", ex);
        }
        finally
        {
            _tickBusy = false;
        }
    }

    private async Task OnTickAsync()
    {
        if (_isPreview || _disposed)
        {
            return;
        }

        if (_session is not null)
        {
            OnPropertyChanged(nameof(RemainingText));
            OnPropertyChanged(nameof(RemainingFraction));
            OnPropertyChanged(nameof(ExpiryText));

            if (_session.Remaining <= TimeSpan.Zero && !_expiryInProgress && !IsBusy && !_isRecovering)
            {
                await ExpireCurrentSessionAsync().ConfigureAwait(true);
                return;
            }
        }

        if (_phase == ClientPhase.Connected && !_isRecovering && !_expiryInProgress && !IsBusy)
        {
            await PollTunnelAsync().ConfigureAwait(true);
            return;
        }

        // Retry outstanding cleanup (firewall restore / route removal) while idle.
        if (!IsBusy && !_isRecovering && !_expiryInProgress && _runtimeState is not null &&
            _phase is ClientPhase.Ready or ClientPhase.Disconnected &&
            DateTimeOffset.UtcNow - _lastCleanupRetryAt > TimeSpan.FromSeconds(5))
        {
            _lastCleanupRetryAt = DateTimeOffset.UtcNow;
            var outcome = await CleanupLocalAsync("thử lại dọn dẹp mạng").ConfigureAwait(true);
            if (outcome.Success)
            {
                _services.Logger.Info("Đã hoàn tất khôi phục định tuyến, Windows Firewall và tệp cấu hình tunnel.");
                NotifyStateChanged();
            }
        }

        if (_session is null && _runtimeState is null && !IsConnected)
        {
            _ticker.Stop();
        }
    }

    private async Task PollTunnelAsync()
    {
        var session = _session;
        var connection = _activeConnection;
        var wg = _wireGuard;
        if (session is null || connection is null || wg is null || _isRecovering)
        {
            return;
        }

        TunnelStatus status;
        try
        {
            status = await _services.WireGuard.QueryStatusAsync(session.Keys.PublicKey, wg).ConfigureAwait(true);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status = new TunnelStatus(false, false, "ERROR", null, 0, 0, "Không truy vấn được trạng thái tunnel.");
        }

        var now = DateTimeOffset.UtcNow;
        if (status.Error is null && status.Running)
        {
            if (_lastTransferSampleAt != default)
            {
                var seconds = (now - _lastTransferSampleAt).TotalSeconds;
                if (seconds > 0.2)
                {
                    var down = status.RxBytes >= _lastRxBytes ? (status.RxBytes - _lastRxBytes) / seconds : 0;
                    var up = status.TxBytes >= _lastTxBytes ? (status.TxBytes - _lastTxBytes) / seconds : 0;
                    _downloadRate = _downloadRate <= 0 ? down : (_downloadRate * 0.45) + (down * 0.55);
                    _uploadRate = _uploadRate <= 0 ? up : (_uploadRate * 0.45) + (up * 0.55);
                }
            }

            _lastRxBytes = status.RxBytes;
            _lastTxBytes = status.TxBytes;
            _lastTransferSampleAt = now;
            OnPropertyChanged(nameof(DownloadRateText));
            OnPropertyChanged(nameof(UploadRateText));
            OnPropertyChanged(nameof(TransferSummaryText));
            OnPropertyChanged(nameof(RxSummaryText));
            OnPropertyChanged(nameof(TxSummaryText));

            if (!_pingBusy && now - _lastPingAt >= TimeSpan.FromSeconds(10) && !_speedTestRunning)
            {
                _ = PingOnceAsync();
            }

            if (status.HasRecentHandshake(now, TimeSpan.FromSeconds(180)))
            {
                _consecutiveUnhealthy = 0;
            }
            else
            {
                _consecutiveUnhealthy++;
                _services.Logger.Warn($"Tunnel chưa có handshake mới (lần {_consecutiveUnhealthy}/3).");
            }
        }
        else
        {
            _consecutiveUnhealthy++;
            _downloadRate = 0;
            _uploadRate = 0;
            OnPropertyChanged(nameof(DownloadRateText));
            OnPropertyChanged(nameof(UploadRateText));
            _services.Logger.Warn($"Tunnel không phản hồi (lần {_consecutiveUnhealthy}/3): {status.Error ?? status.StateText}");
        }

        if (_consecutiveUnhealthy >= 3 && _phase == ClientPhase.Connected && !_isRecovering && !_expiryInProgress)
        {
            await RecoverTunnelAsync().ConfigureAwait(true);
        }
    }

    private async Task PingOnceAsync()
    {
        if (_pingBusy)
        {
            return;
        }

        _pingBusy = true;
        _lastPingAt = DateTimeOffset.UtcNow;
        try
        {
            var result = await _services.Diagnostics.PingAsync(_config.PingTarget).ConfigureAwait(true);
            if (_phase == ClientPhase.Connected)
            {
                _pingMs = result;
                OnPropertyChanged(nameof(PingText));
            }
        }
        finally
        {
            _pingBusy = false;
        }
    }

    private async Task RecoverTunnelAsync()
    {
        var session = _session;
        var wg = _wireGuard;
        var connection = _activeConnection;
        if (session is null || wg is null || connection is null || _isRecovering)
        {
            return;
        }

        _isRecovering = true;
        NotifyStateChanged();
        try
        {
            _services.Logger.Warn("Tunnel mất kết nối. Bắt đầu tự khôi phục (tối đa 3 lần)…");
            var configPath = _services.Paths.TunnelConfigPath;
            for (var attempt = 1; attempt <= 3; attempt++)
            {
                if (_disposed || _phase != ClientPhase.Connected || _session?.Envelope.Session.Id != session.Envelope.Session.Id)
                {
                    return;
                }

                _operationDetail = $"Đang tự khôi phục tunnel (lần {attempt}/3)…";
                OnPropertyChanged(nameof(StateSubtitle));
                _services.Logger.Warn($"Tự khôi phục tunnel: lần {attempt}/3.");
                await _services.WireGuard.StopTunnelAsync(wg).ConfigureAwait(true);

                if (!File.Exists(configPath))
                {
                    var rebuilt = WireGuardConfigBuilder.Build(session.Keys.PrivateKey, connection);
                    var write = await _services.WireGuard.WriteConfigAsync(configPath, rebuilt).ConfigureAwait(true);
                    if (!write.Success)
                    {
                        _services.Logger.Error("Không ghi lại được cấu hình tunnel để khôi phục.");
                        continue;
                    }
                }

                var start = await _services.WireGuard.StartTunnelAsync(wg, configPath).ConfigureAwait(true);
                if (!start.Success)
                {
                    _services.Logger.Warn($"Khôi phục lần {attempt} thất bại: {start.ErrorMessage}");
                    await Task.Delay(600).ConfigureAwait(true);
                    continue;
                }

                var ready = await WaitForHandshakeAsync(session.Keys.PublicKey, DateTimeOffset.UtcNow.AddSeconds(-5), TimeSpan.FromSeconds(8)).ConfigureAwait(true);
                if (ready)
                {
                    _consecutiveUnhealthy = 0;
                    _lastTransferSampleAt = default;
                    _operationDetail = string.Empty;
                    _services.Logger.Info($"Đã khôi phục tunnel WireGuard thành công (lần {attempt}).");
                    var ip = await VerifyPublicIpAsync(2).ConfigureAwait(true);
                    if (ip is null)
                    {
                        _services.Logger.Warn("Tunnel đã có handshake nhưng chưa xác minh lại được IP công khai.");
                    }
                    else if (!string.Equals(ip, _currentPublicIp, StringComparison.Ordinal))
                    {
                        _services.Logger.Warn($"IP công khai sau khôi phục thay đổi: {_currentPublicIp ?? "—"} → {ip}.");
                        _currentPublicIp = ip;
                        OnPropertyChanged(nameof(PublicIpText));
                    }

                    return;
                }

                _services.Logger.Warn($"Khôi phục lần {attempt} không có handshake.");
                await Task.Delay(400).ConfigureAwait(true);
            }

            // Unrecoverable: stop monitoring, tear everything down and restore the physical network.
            _services.Logger.Error("Không thể khôi phục tunnel sau 3 lần. Đang ngắt kết nối và khôi phục mạng.");
            var outcome = await CleanupLocalAsync("khôi phục tunnel thất bại").ConfigureAwait(true);
            ClearConnectedRuntime();
            _operationDetail = string.Empty;
            _isRecovering = false;
            SetPhase(_session is not null ? ClientPhase.Ready : ClientPhase.Disconnected);
            ShowNotification(
                outcome.Success
                    ? "Không thể khôi phục tunnel sau 3 lần. Đã ngắt kết nối và khôi phục mạng; phiên vẫn còn hiệu lực để thử lại."
                    : "Không thể khôi phục tunnel và chưa dọn sạch hoàn toàn cấu hình mạng. Hãy thử kết nối lại hoặc khởi động lại ứng dụng.",
                NotificationKind.Error);
        }
        finally
        {
            _isRecovering = false;
            NotifyStateChanged();
            EnsureSessionTicker();
        }
    }

    // ======================= Connect =======================

    private async Task ConnectAsync()
    {
        if (!await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        try
        {
            if (_phase != ClientPhase.Ready || _session is null)
            {
                return;
            }

            var session = _session;
            if (session.Remaining <= TimeSpan.Zero)
            {
                // Expiry needs the operation lock, so hand over to the ticker instead of expiring under the lock.
                EnsureSessionTicker();
                ShowNotification("Phiên đã hết hạn. Đang ngắt kết nối và dọn dẹp…", NotificationKind.Warning);
                return;
            }

            if (!OperatingSystem.IsWindows() || !AdminPrivilege.IsAdministrator())
            {
                FailConnect("Cần chạy SUZ VPN với quyền Administrator để cấu hình tunnel, định tuyến và Windows Firewall.");
                return;
            }

            var pending = _runtimeState ?? _services.RuntimeState.Load();
            if (pending is not null)
            {
                _runtimeState = pending;
                _services.Logger.Warn("Đang hoàn tất khôi phục cấu hình mạng trước khi kết nối…");
                var recovered = await CleanupLocalAsync("trước khi kết nối").ConfigureAwait(true);
                if (!recovered.Success)
                {
                    FailConnect("Không khôi phục xong cấu hình mạng cũ nên chưa thể kết nối. Hãy thử lại.");
                    return;
                }
            }

            SetPhase(ClientPhase.Connecting);
            _operationDetail = "Đang kiểm tra cấu hình và WireGuard…";
            NotifyStateChanged();

            var envelope = session.Envelope;
            var connection = envelope.Connection;
            if (connection is null || string.IsNullOrWhiteSpace(envelope.Session.ExitIp))
            {
                FailConnect("Phiên hiện tại thiếu thông tin kết nối. Hãy kết thúc phiên và khởi tạo vốn mới.");
                return;
            }

            try
            {
                SessionProvisioningService.ValidateEnvelope(envelope);
            }
            catch (ProvisioningException ex)
            {
                FailConnect(ex.UserMessage);
                return;
            }

            if (!PublicIpService.IsValidIpCheckUrl(_config.IpCheckUrl))
            {
                FailConnect("IP check URL không hợp lệ (phải là HTTPS). Hãy kiểm tra Cài đặt.");
                return;
            }

            var wg = _services.WireGuard.DetectInstallation(_config.WireGuardDirectory);
            _wireGuard = wg;
            if (!wg.IsInstalled)
            {
                FailConnect(wg.Message);
                return;
            }

            _operationDetail = "Đang phân giải endpoint VPN…";
            OnPropertyChanged(nameof(StateSubtitle));
            var resolved = await ResolveEndpointIpsAsync(connection.Endpoint).ConfigureAwait(true);
            if (!resolved.Success)
            {
                FailConnect(resolved.Error ?? "Không phân giải được endpoint VPN.");
                return;
            }

            var endpointIps = resolved.Ips;
            var port = GetEndpointPort(connection.Endpoint);
            var effectiveConnection = CloneConnection(connection, $"{endpointIps[0]}:{port}");

            _operationDetail = "Đang đọc bảng định tuyến vật lý…";
            OnPropertyChanged(nameof(StateSubtitle));
            RouteSnapshot snapshot;
            try
            {
                snapshot = await _services.Routing.CaptureRoutesAsync().ConfigureAwait(true);
            }
            catch (RoutingOperationException ex)
            {
                FailConnect(ex.Message);
                return;
            }

            if (RoutingPlanner.FindDefaultRoutes(snapshot).Count == 0)
            {
                FailConnect("Không tìm thấy tuyến mặc định IPv4 vật lý. Hãy kiểm tra kết nối mạng trước khi bật VPN.");
                return;
            }

            IReadOnlyList<string> rdpPeers;
            try
            {
                rdpPeers = await _services.Routing.GetActiveRdpPeerAddressesAsync().ConfigureAwait(true);
            }
            catch (RoutingOperationException ex)
            {
                FailConnect(ex.Message);
                return;
            }

            if (rdpPeers.Count == 0 && _services.Routing.IsRemoteDesktopSession())
            {
                FailConnect("Không phát hiện kết nối RDP đang hoạt động trong phiên RDP. Đã hủy kết nối để tránh làm rớt phiên làm việc.");
                return;
            }

            var protectedIps = new List<string>();
            foreach (var ip in rdpPeers.Concat(endpointIps).Concat(_config.ParseProtectedIps()))
            {
                if (!protectedIps.Contains(ip, StringComparer.Ordinal))
                {
                    protectedIps.Add(ip);
                }
            }

            var plan = RoutingPlanner.PlanBypasses(snapshot, protectedIps);
            var criticalIps = new HashSet<string>(rdpPeers.Concat(endpointIps), StringComparer.Ordinal);
            var missingCritical = plan.UnroutableIps.Where(criticalIps.Contains).ToList();
            if (missingCritical.Count > 0)
            {
                FailConnect($"Không tìm thấy tuyến vật lý tới {string.Join(", ", missingCritical)} để bảo toàn RDP/endpoint. Đã hủy kết nối.");
                return;
            }

            foreach (var ignored in plan.IgnoredIps)
            {
                _services.Logger.Warn($"Bỏ qua IP cần bảo vệ không hợp lệ: {ignored}");
            }

            // Write-ahead state: even if the process dies during the next steps, startup recovery knows what to undo.
            var state = new RuntimeState
            {
                TunnelName = SuzVpnConstants.TunnelName,
                BypassRoutes = plan.RoutesToAdd.Select(RuntimeStateStore.ToRecord).ToList(),
                ProtectedIps = protectedIps,
                EndpointIps = endpointIps,
                KillSwitchApplied = false
            };

            try
            {
                _services.RuntimeState.Save(state);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                FailConnect("Không ghi được tệp trạng thái mạng tạm thời. Hãy kiểm tra quyền ghi vào thư mục SUZ VPN.");
                return;
            }

            _runtimeState = state;

            if (plan.RoutesToAdd.Count > 0)
            {
                _operationDetail = $"Đang khóa {plan.RoutesToAdd.Count} tuyến /32 bảo toàn RDP/endpoint qua NIC vật lý…";
                OnPropertyChanged(nameof(StateSubtitle));
                _services.Logger.Info(
                    $"Tuyến bypass /32 qua NIC vật lý: {plan.RoutesToAdd.Count} mới" +
                    (plan.AlreadyPresent.Count > 0 ? $", {plan.AlreadyPresent.Count} đã có sẵn" : string.Empty) +
                    $" (RDP: {rdpPeers.Count}, endpoint: {endpointIps.Count}, quản trị bổ sung: {protectedIps.Count - criticalIps.Count}).");

                var add = await _services.Routing.AddBypassRoutesAsync(plan.RoutesToAdd).ConfigureAwait(true);
                if (!add.Success)
                {
                    _services.Logger.Error("Không thêm được tuyến bypass: " + add.ErrorMessage);
                    var rollback = await CleanupLocalAsync("hoàn tác tuyến bypass sau lỗi").ConfigureAwait(true);
                    _activeConnection = null;
                    _phase = ClientPhase.Ready;
                    _services.Logger.Error("Kết nối thất bại: " + add.ErrorMessage);
                    NotifyStateChanged();
                    ShowNotification($"Không thể kết nối: {add.ErrorMessage} {(rollback.Success ? "Đã hoàn tác thay đổi." : "Chưa dọn sạch hoàn toàn; sẽ thử lại.")}", NotificationKind.Error);
                    return;
                }

                state.BypassRoutes = plan.RoutesToAdd.Select(RuntimeStateStore.ToRecord).ToList();
                PersistRuntimeState();
            }

            _operationDetail = "Đang ghi cấu hình tunnel (ACL hạn chế) và khởi động WireGuard…";
            OnPropertyChanged(nameof(StateSubtitle));
            string configText;
            try
            {
                configText = WireGuardConfigBuilder.Build(session.Keys.PrivateKey, effectiveConnection);
            }
            catch (ArgumentException ex)
            {
                await CleanupLocalAsync("cấu hình tunnel không hợp lệ").ConfigureAwait(true);
                FailConnect($"Cấu hình tunnel không hợp lệ: {ex.Message}");
                return;
            }

            var write = await _services.WireGuard.WriteConfigAsync(_services.Paths.TunnelConfigPath, configText).ConfigureAwait(true);
            if (!write.Success)
            {
                await CleanupLocalAsync("không ghi được cấu hình tunnel").ConfigureAwait(true);
                FailConnect(write.ErrorMessage ?? "Không ghi được cấu hình tunnel.");
                return;
            }

            var start = await _services.WireGuard.StartTunnelAsync(wg, _services.Paths.TunnelConfigPath).ConfigureAwait(true);
            if (!start.Success)
            {
                await CleanupLocalAsync("không khởi động được tunnel").ConfigureAwait(true);
                FailConnect(start.ErrorMessage ?? "Không khởi động được tunnel WireGuard.");
                return;
            }

            _operationDetail = "Đang chờ handshake WireGuard…";
            OnPropertyChanged(nameof(StateSubtitle));
            var handshake = await WaitForHandshakeAsync(session.Keys.PublicKey, minUnix: null, TimeSpan.FromSeconds(12)).ConfigureAwait(true);
            if (!handshake)
            {
                await CleanupLocalAsync("tunnel không có handshake").ConfigureAwait(true);
                FailConnect("Tunnel đã khởi động nhưng không có handshake WireGuard. Hãy kiểm tra firewall VPS, khóa công khai và endpoint.");
                return;
            }

            _operationDetail = "Đang xác minh IP công khai thực tế qua tunnel…";
            OnPropertyChanged(nameof(StateSubtitle));
            var actualIp = await VerifyPublicIpAsync(3).ConfigureAwait(true);
            if (actualIp is null)
            {
                await CleanupLocalAsync("không xác minh được IP công khai").ConfigureAwait(true);
                FailConnect("Không lấy được IP công khai qua tunnel nên chưa thể xác nhận kết nối. Hãy kiểm tra IP check URL và định tuyến VPS.");
                return;
            }

            if (!string.Equals(actualIp, envelope.Session.ExitIp, StringComparison.Ordinal))
            {
                await CleanupLocalAsync("IP công khai không khớp IP thoát phiên").ConfigureAwait(true);
                FailConnect($"IP công khai thực tế ({actualIp}) không khớp IP thoát của phiên ({envelope.Session.ExitIp}). Kiểm tra SUZ_EXIT_IPS và quy tắc SNAT/nftables trên VPS.");
                return;
            }

            if (_killSwitchEnabled)
            {
                _operationDetail = "Đang bật Kill Switch (Windows Firewall ActiveStore)…";
                OnPropertyChanged(nameof(StateSubtitle));
                _activeConnection = effectiveConnection;
                _protectedIps = protectedIps;
                _endpointIps = endpointIps;
                var enabled = await EnableKillSwitchForActiveTunnelAsync().ConfigureAwait(true);
                if (!enabled)
                {
                    await CleanupLocalAsync("hoàn tác sau lỗi Kill Switch").ConfigureAwait(true);
                    FailConnect("Không bật được Kill Switch nên đã hủy kết nối để tránh rò rỉ lưu lượng. Hãy kiểm tra Windows Firewall rồi thử lại hoặc tắt Kill Switch.");
                    return;
                }
            }

            // Commit connected state.
            _activeConnection = effectiveConnection;
            _physicalSnapshot = snapshot;
            _rdpPeers.Clear();
            _rdpPeers.AddRange(rdpPeers);
            _protectedIps = protectedIps;
            _endpointIps = endpointIps;
            _rdpProtectedCount = rdpPeers.Count;
            _bypassRouteCount = state.BypassRoutes.Count;
            _currentPublicIp = actualIp;
            _runtimeState = state;
            _killSwitchLive = state.KillSwitchApplied;
            _operationDetail = string.Empty;
            _consecutiveUnhealthy = 0;
            ResetTransferRates();
            SetPhase(ClientPhase.Connected);

            _services.Logger.Info($"Đã kết nối WireGuard tới {effectiveConnection.Endpoint} · handshake OK · IP công khai {actualIp} khớp IP thoát phiên.");
            if (_killSwitchLive)
            {
                _services.Logger.Info("Kill Switch đang bật: Windows Firewall default outbound = Block (ActiveStore, tự gỡ khi thoát).");
            }
            else if (_killSwitchEnabled)
            {
                _services.Logger.Warn("Kill Switch được cấu hình bật nhưng chưa áp dụng.");
            }
            else
            {
                _services.Logger.Info("Kill Switch đang tắt theo cài đặt.");
            }

            ShowNotification($"Đã kết nối an toàn. IP công khai: {actualIp}", NotificationKind.Success);
            EnsureSessionTicker();
            _ = PingOnceAsync();
        }
        finally
        {
            NotifyStateChanged();
            _operationLock.Release();
        }
    }

    private void FailConnect(string message)
    {
        _services.Logger.Error("Kết nối thất bại: " + message);
        _activeConnection = null;
        _operationDetail = string.Empty;
        _killSwitchLive = false;
        _phase = _session is not null ? ClientPhase.Ready : ClientPhase.Disconnected;
        NotifyStateChanged();
        ShowNotification(message, NotificationKind.Error);
    }

    // ======================= Disconnect (keep session) =======================

    private async Task DisconnectAsync()
    {
        if (!await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        try
        {
            if (_phase != ClientPhase.Connected)
            {
                return;
            }

            SetPhase(ClientPhase.Disconnecting);
            _operationDetail = string.Empty;
            _services.Logger.Info("Đang ngắt kết nối tunnel (giữ phiên trên backend)…");
            var outcome = await CleanupLocalAsync("ngắt kết nối").ConfigureAwait(true);
            if (!outcome.TunnelStopped)
            {
                _services.Logger.Error("Không ngắt được tunnel: " + outcome.Error);
                SetPhase(ClientPhase.Connected);
                EnsureSessionTicker();
                ShowNotification("Không ngắt được tunnel WireGuard; kết nối vẫn đang hoạt động. Hãy thử lại.", NotificationKind.Error);
                return;
            }

            ClearConnectedRuntime();
            _operationDetail = string.Empty;
            SetPhase(_session is not null ? ClientPhase.Ready : ClientPhase.Disconnected);
            EnsureSessionTicker();

            if (outcome.Success)
            {
                _services.Logger.Info("Đã ngắt kết nối. Tunnel đã tháo, mạng vật lý được khôi phục; phiên vẫn được giữ trên backend.");
                ShowNotification("Đã ngắt kết nối. Phiên vẫn còn hiệu lực để kết nối lại.", NotificationKind.Info);
            }
            else
            {
                _services.Logger.Error("Đã ngắt tunnel nhưng chưa khôi phục xong mạng/firewall: " + outcome.Error);
                ShowNotification("Đã ngắt tunnel nhưng chưa khôi phục xong định tuyến/firewall. SUZ VPN sẽ tự thử lại; kiểm tra mạng nếu Internet chưa hoạt động.", NotificationKind.Error);
            }
        }
        finally
        {
            NotifyStateChanged();
            _operationLock.Release();
        }
    }

    // ======================= Change IP =======================

    private async Task ChangeIpAsync()
    {
        if (!await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        try
        {
            if (_phase != ClientPhase.Connected || _session is null)
            {
                return;
            }

            var oldSession = _session;
            var oldIp = _currentPublicIp;
            var oldExit = oldSession.Envelope.Session.ExitIp;
            var oldConnection = _activeConnection;
            var wg = _wireGuard;
            var oldSnapshot = _physicalSnapshot;
            var oldProtectedIps = _protectedIps.ToList();
            var oldEndpointIps = _endpointIps.ToList();
            if (oldConnection is null || wg is null || oldSnapshot is null ||
                string.IsNullOrWhiteSpace(oldIp) || string.IsNullOrWhiteSpace(oldExit))
            {
                ShowNotification("Thiếu thông tin kết nối hiện tại để đổi IP. Hãy ngắt rồi kết nối lại.", NotificationKind.Warning);
                return;
            }

            if (oldSession.Remaining <= TimeSpan.FromSeconds(30))
            {
                ShowNotification("Phiên sắp hết hạn. Hãy kết thúc phiên và khởi tạo vốn mới thay vì đổi IP.", NotificationKind.Warning);
                return;
            }

            var confirmed = await _services.Dialogs.ConfirmAsync(new ConfirmOptions(
                "Đổi IP thoát",
                $"SUZ VPN sẽ tạo một phiên mới trên backend (loại trừ IP thoát {oldExit}) trước khi tháo tunnel hiện tại. " +
                "Nếu phiên mới không tạo được, tunnel hiện tại được giữ nguyên. Trong lúc chuyển, kết nối mạng có thể gián đoạn vài giây. Tiếp tục?",
                "Đổi IP",
                "Hủy",
                false,
                "\uE895")).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }

            SetPhase(ClientPhase.RotatingIp);
            _jobStatus = null;
            _operationDetail = "Đang tạo phiên mới với IP thoát khác…";
            NotifyStateChanged();
            _services.Logger.Info($"Bắt đầu đổi IP: tạo phiên mới (loại trừ IP thoát {oldExit}) trước khi tháo tunnel hiện tại.");

            ClientSessionContext newSession;
            try
            {
                newSession = await ProvisionSessionCoreAsync(oldExit, HandleProvisionProgress).ConfigureAwait(true);
            }
            catch (ProvisioningException ex)
            {
                _services.Logger.Warn($"Không thể đổi IP: {ex.UserMessage} Phiên hiện tại được giữ nguyên.");
                AbortRotationKeepingOld($"Không thể đổi IP: {ex.UserMessage} Phiên hiện tại được giữ nguyên.");
                return;
            }
            catch (Exception ex) when (ex is ApiException or NetworkRequestException or CredentialStoreException or ArgumentException or InvalidOperationException)
            {
                _services.Logger.Error("Không thể đổi IP do lỗi cấu hình/kết nối. Phiên hiện tại được giữ nguyên.", ex);
                AbortRotationKeepingOld("Không thể đổi IP do lỗi cấu hình/kết nối. Phiên hiện tại được giữ nguyên.");
                return;
            }

            var newExit = newSession.Envelope.Session.ExitIp;
            var newConnectionRaw = newSession.Envelope.Connection;
            if (newConnectionRaw is null || string.IsNullOrWhiteSpace(newExit) || newExit == oldExit ||
                newSession.Envelope.Session.Id == oldSession.Envelope.Session.Id)
            {
                await TryRevokeQuietAsync(newSession, "phiên mới không hợp lệ/trùng IP thoát").ConfigureAwait(true);
                AbortRotationKeepingOld("Backend trả về phiên mới không hợp lệ hoặc trùng IP thoát cũ. Phiên hiện tại được giữ nguyên.");
                return;
            }

            _operationDetail = $"Phiên mới sẵn sàng (IP thoát dự kiến {newExit}). Đang chuẩn bị thay tunnel…";
            OnPropertyChanged(nameof(StateSubtitle));
            _services.Logger.Info($"Phiên mới {newSession.Envelope.Session.Id} đã sẵn sàng với IP thoát dự kiến {newExit}.");

            var resolved = await ResolveEndpointIpsAsync(newConnectionRaw.Endpoint).ConfigureAwait(true);
            if (!resolved.Success)
            {
                await TryRevokeQuietAsync(newSession, "không phân giải được endpoint mới").ConfigureAwait(true);
                AbortRotationKeepingOld($"Không thể đổi IP: {resolved.Error} Phiên hiện tại được giữ nguyên.");
                return;
            }

            var newEndpointIps = resolved.Ips;
            var newEffectiveConnection = CloneConnection(newConnectionRaw, $"{newEndpointIps[0]}:{GetEndpointPort(newConnectionRaw.Endpoint)}");
            var newProtectedIps = new List<string>(oldProtectedIps);
            var additionalNeeded = new List<string>();
            foreach (var ip in newEndpointIps)
            {
                if (!oldProtectedIps.Contains(ip, StringComparer.Ordinal) && !additionalNeeded.Contains(ip, StringComparer.Ordinal))
                {
                    additionalNeeded.Add(ip);
                }
            }

            var addedExtraRoutes = new List<BypassRoute>();
            if (additionalNeeded.Count > 0)
            {
                var extraPlan = RoutingPlanner.PlanBypasses(oldSnapshot, additionalNeeded);
                if (extraPlan.UnroutableIps.Count > 0)
                {
                    await TryRevokeQuietAsync(newSession, "endpoint mới không có tuyến vật lý").ConfigureAwait(true);
                    AbortRotationKeepingOld("Không thể đổi IP: endpoint mới không có tuyến vật lý. Phiên hiện tại được giữ nguyên.");
                    return;
                }

                if (extraPlan.RoutesToAdd.Count > 0)
                {
                    var add = await _services.Routing.AddBypassRoutesAsync(extraPlan.RoutesToAdd).ConfigureAwait(true);
                    if (!add.Success)
                    {
                        await _services.Routing.RemoveBypassRoutesAsync(add.Applied.Count > 0 ? add.Applied : extraPlan.RoutesToAdd).ConfigureAwait(true);
                        await TryRevokeQuietAsync(newSession, "không thêm được tuyến endpoint mới").ConfigureAwait(true);
                        AbortRotationKeepingOld("Không thể đổi IP: không thêm được tuyến bảo vệ endpoint mới. Phiên hiện tại được giữ nguyên.");
                        return;
                    }

                    addedExtraRoutes.AddRange(extraPlan.RoutesToAdd);
                    if (_runtimeState is not null)
                    {
                        _runtimeState.BypassRoutes = _runtimeState.BypassRoutes
                            .Concat(addedExtraRoutes.Select(RuntimeStateStore.ToRecord)).ToList();
                        PersistRuntimeState();
                    }
                }

                foreach (var ip in additionalNeeded)
                {
                    if (!newProtectedIps.Contains(ip, StringComparer.Ordinal))
                    {
                        newProtectedIps.Add(ip);
                    }
                }
            }

            async Task CleanupAddedRoutesAsync()
            {
                if (addedExtraRoutes.Count == 0)
                {
                    return;
                }

                var extraIps = new HashSet<string>(addedExtraRoutes.Select(r => r.DestinationIp), StringComparer.Ordinal);
                var removal = await _services.Routing.RemoveBypassRoutesAsync(addedExtraRoutes).ConfigureAwait(true);
                if (_runtimeState is not null)
                {
                    _runtimeState.BypassRoutes = _runtimeState.BypassRoutes
                        .Where(r => !extraIps.Contains(r.DestinationIp) || !removal.Success).ToList();
                    PersistRuntimeState();
                }
            }

            async Task AbortRotationKeepingOldAsyncLocal(string message)
            {
                await CleanupAddedRoutesAsync().ConfigureAwait(true);
                await TryRevokeQuietAsync(newSession, "hủy phiên mới").ConfigureAwait(true);
                _operationDetail = string.Empty;
                _jobStatus = null;
                SetPhase(ClientPhase.Connected);
                EnsureSessionTicker();
                _services.Logger.Warn("Đã hủy đổi IP; phiên hiện tại được giữ nguyên.");
                ShowNotification(message, NotificationKind.Warning);
            }

            // Temporarily lift the kill switch so the new tunnel address is not blocked while rules are rebuilt.
            var killSwitchWasActive = _runtimeState?.KillSwitchApplied == true;
            if (killSwitchWasActive && _runtimeState is not null)
            {
                _operationDetail = "Đang tạm gỡ Kill Switch để chuyển tunnel…";
                OnPropertyChanged(nameof(StateSubtitle));
                var disabled = await DisableKillSwitchWithRetryAsync(_runtimeState).ConfigureAwait(true);
                if (!disabled.Success)
                {
                    _services.Logger.Error("Không tạm gỡ được Kill Switch nên hủy đổi IP: " + string.Join("; ", disabled.Errors));
                    await AbortRotationKeepingOldAsyncLocal("Không thể tạm gỡ Kill Switch nên đã hủy đổi IP. Phiên hiện tại được giữ nguyên.").ConfigureAwait(true);
                    return;
                }

                _runtimeState.KillSwitchApplied = false;
                _runtimeState.FirewallProfiles = new List<FirewallProfileBackup>();
                _killSwitchLive = false;
                PersistRuntimeState();
                _services.Logger.Info("Đã tạm gỡ Kill Switch trong lúc chuyển tunnel.");
            }

            async Task<bool> TryRollbackToOldAsync(string reason)
            {
                _services.Logger.Warn($"Đổi IP thất bại ({reason}). Đang khôi phục tunnel cũ…");
                _activeConnection = oldConnection;
                _protectedIps = oldProtectedIps;
                _endpointIps = oldEndpointIps;
                _killSwitchLive = false;
                await _services.WireGuard.StopTunnelAsync(wg).ConfigureAwait(true);
                _services.WireGuard.DeleteConfigFile(_services.Paths.TunnelConfigPath);
                var restored = await RestoreOldTunnelAsync(oldSession, oldConnection, wg).ConfigureAwait(true);
                if (restored.Restored)
                {
                    await CleanupAddedRoutesAsync().ConfigureAwait(true);
                    await TryRevokeQuietAsync(newSession, "phiên mới không vượt qua xác minh").ConfigureAwait(true);
                    _operationDetail = string.Empty;
                    _jobStatus = null;
                    _consecutiveUnhealthy = 0;
                    ResetTransferRates();
                    SetPhase(ClientPhase.Connected);
                    EnsureSessionTicker();
                    if (restored.KillSwitchError is not null)
                    {
                        ShowNotification($"Đổi IP thất bại: {reason} Đã khôi phục tunnel cũ nhưng chưa bật lại được Kill Switch: {restored.KillSwitchError}", NotificationKind.Error);
                    }
                    else
                    {
                        _services.Logger.Info("Đã khôi phục tunnel cũ và giữ nguyên phiên hiện tại.");
                        ShowNotification($"Đổi IP thất bại: {reason} Đã khôi phục tunnel cũ; phiên hiện tại được giữ nguyên.", NotificationKind.Warning);
                    }

                    return true;
                }

                _services.Logger.Error("Không khôi phục được tunnel cũ: " + restored.Error);
                var cleanup = await CleanupLocalAsync("hoàn tác đổi IP thất bại").ConfigureAwait(true);
                await TryRevokeQuietAsync(newSession, "phiên mới không vượt qua xác minh").ConfigureAwait(true);
                ClearConnectedRuntime();
                _operationDetail = string.Empty;
                _jobStatus = null;
                var oldExpired = oldSession.Remaining <= TimeSpan.Zero;
                if (oldExpired)
                {
                    _session = null;
                }

                SetPhase(oldExpired ? ClientPhase.Disconnected : ClientPhase.Ready);
                EnsureSessionTicker();
                ShowNotification(
                    "Đổi IP thất bại và không khôi phục được tunnel cũ. Đã dọn dẹp kết nối" +
                    (oldExpired ? "." : "; phiên cũ vẫn còn hiệu lực, hãy nhấn Kết nối để thử lại.") +
                    (cleanup.Success ? string.Empty : " (Chưa dọn sạch hoàn toàn; sẽ thử lại.)"),
                    NotificationKind.Error);
                return false;
            }

            // Tear down the old tunnel and bring up the new one.
            _operationDetail = "Đang tháo tunnel cũ và khởi động tunnel mới…";
            OnPropertyChanged(nameof(StateSubtitle));
            var stopOld = await _services.WireGuard.StopTunnelAsync(wg).ConfigureAwait(true);
            if (!stopOld.Success)
            {
                if (killSwitchWasActive)
                {
                    var reenabled = await EnableKillSwitchForActiveTunnelAsync().ConfigureAwait(true);
                    if (!reenabled)
                    {
                        _services.Logger.Error("Không bật lại được Kill Switch sau khi không tháo được tunnel cũ.");
                    }
                }

                await AbortRotationKeepingOldAsyncLocal("Không tháo được tunnel cũ nên đã hủy đổi IP. Phiên hiện tại được giữ nguyên.").ConfigureAwait(true);
                return;
            }

            if (!_services.WireGuard.DeleteConfigFile(_services.Paths.TunnelConfigPath).Success)
            {
                _services.Logger.Warn("Không xóa được tệp cấu hình tunnel cũ trước khi ghi tệp mới.");
            }

            string? failureReason = null;
            string? newIp = null;
            try
            {
                var newConfigText = WireGuardConfigBuilder.Build(newSession.Keys.PrivateKey, newEffectiveConnection);
                var writeNew = await _services.WireGuard.WriteConfigAsync(_services.Paths.TunnelConfigPath, newConfigText).ConfigureAwait(true);
                if (!writeNew.Success)
                {
                    failureReason = writeNew.ErrorMessage ?? "Không ghi được cấu hình tunnel mới.";
                }
                else
                {
                    var startNew = await _services.WireGuard.StartTunnelAsync(wg, _services.Paths.TunnelConfigPath).ConfigureAwait(true);
                    if (!startNew.Success)
                    {
                        failureReason = startNew.ErrorMessage ?? "Không khởi động được tunnel mới.";
                    }
                }
            }
            catch (ArgumentException ex)
            {
                failureReason = "Cấu hình tunnel mới không hợp lệ: " + ex.Message;
            }

            if (failureReason is null)
            {
                _operationDetail = "Đang chờ handshake của tunnel mới…";
                OnPropertyChanged(nameof(StateSubtitle));
                var handshake = await WaitForHandshakeAsync(newSession.Keys.PublicKey, minUnix: null, TimeSpan.FromSeconds(12)).ConfigureAwait(true);
                if (!handshake)
                {
                    failureReason = "Tunnel mới không có handshake WireGuard.";
                }
                else
                {
                    _operationDetail = "Đang xác minh IP công khai thực tế của tunnel mới…";
                    OnPropertyChanged(nameof(StateSubtitle));
                    newIp = await VerifyPublicIpAsync(3).ConfigureAwait(true);
                    if (newIp is null)
                    {
                        failureReason = "Không xác minh được IP công khai qua tunnel mới.";
                    }
                    else if (string.Equals(newIp, oldIp, StringComparison.Ordinal))
                    {
                        failureReason = $"IP công khai thực tế không đổi ({newIp}).";
                    }
                    else if (!string.Equals(newIp, newExit, StringComparison.Ordinal))
                    {
                        failureReason = $"IP công khai thực tế ({newIp}) không khớp IP thoát của phiên mới ({newExit}).";
                    }
                }
            }

            if (failureReason is not null)
            {
                await TryRollbackToOldAsync(failureReason).ConfigureAwait(true);
                return;
            }

            // New tunnel is verified; rebuild the kill switch against the new tunnel before revoking the old session.
            _activeConnection = newEffectiveConnection;
            _protectedIps = newProtectedIps;
            _endpointIps = newEndpointIps;
            _killSwitchLive = false;
            if (_runtimeState is not null)
            {
                _runtimeState.ProtectedIps = newProtectedIps;
                _runtimeState.EndpointIps = newEndpointIps;
                PersistRuntimeState();
            }

            if (_killSwitchEnabled)
            {
                _operationDetail = "Đang bật lại Kill Switch cho tunnel mới…";
                OnPropertyChanged(nameof(StateSubtitle));
                var enabled = await EnableKillSwitchForActiveTunnelAsync().ConfigureAwait(true);
                if (!enabled)
                {
                    await TryRollbackToOldAsync("Không bật được Kill Switch cho tunnel mới.").ConfigureAwait(true);
                    return;
                }
            }

            // Commit the new session.
            _session = newSession;
            _sessionTransport = _config.IsGitHubMode ? ApiModes.GitHub : ApiModes.Direct;
            _jobStatus = newSession.JobStatus;
            _activeConnection = newEffectiveConnection;
            _protectedIps = newProtectedIps;
            _endpointIps = newEndpointIps;
            _rdpProtectedCount = _rdpPeers.Count;
            _bypassRouteCount = _runtimeState?.BypassRoutes.Count ?? 0;
            _currentPublicIp = newIp;
            _killSwitchLive = _runtimeState?.KillSwitchApplied == true;
            _operationDetail = string.Empty;
            _consecutiveUnhealthy = 0;
            ResetTransferRates();
            if (_runtimeState is not null)
            {
                _runtimeState.ProtectedIps = newProtectedIps;
                _runtimeState.EndpointIps = newEndpointIps;
                _runtimeState.TunnelAlias = SuzVpnConstants.TunnelName;
                _runtimeState.ClientAddressCidr = newEffectiveConnection.ClientAddress;
                _runtimeState.DnsServers = newEffectiveConnection.Dns.ToList();
                PersistRuntimeState();
            }

            SetPhase(ClientPhase.Connected);
            EnsureSessionTicker();
            _ = PingOnceAsync();
            _services.Logger.Info($"Đổi IP thành công: {oldIp} → {newIp} (IP thoát phiên mới {newExit}). Tunnel mới đã được xác minh thực tế.");

            var oldRevoked = await RevokeOnBackendAsync(oldSession).ConfigureAwait(true);
            if (oldRevoked.Success)
            {
                _services.Logger.Info($"Đã thu hồi phiên cũ {oldSession.Envelope.Session.Id}.");
            }
            else
            {
                _services.Logger.Warn($"Chưa thu hồi được phiên cũ {oldSession.Envelope.Session.Id}: {oldRevoked.Error}. Phiên cũ sẽ tự hết hạn.");
            }

            ShowNotification($"Đổi IP thành công: {oldIp} → {newIp}", NotificationKind.Success);
        }
        finally
        {
            NotifyStateChanged();
            _operationLock.Release();
        }
    }

    private void AbortRotationKeepingOld(string message)
    {
        _operationDetail = string.Empty;
        _jobStatus = null;
        SetPhase(ClientPhase.Connected);
        EnsureSessionTicker();
        ShowNotification(message, NotificationKind.Warning);
    }

    private async Task<(bool Restored, string? Error, string? KillSwitchError)> RestoreOldTunnelAsync(
        ClientSessionContext oldSession,
        WireGuardConnectionInfo oldConnection,
        WireGuardInstallation wg)
    {
        try
        {
            await _services.WireGuard.StopTunnelAsync(wg).ConfigureAwait(true);
            _services.WireGuard.DeleteConfigFile(_services.Paths.TunnelConfigPath);
            if (oldSession.Remaining <= TimeSpan.Zero)
            {
                return (false, "Phiên cũ đã hết hạn.", null);
            }

            var text = WireGuardConfigBuilder.Build(oldSession.Keys.PrivateKey, oldConnection);
            var write = await _services.WireGuard.WriteConfigAsync(_services.Paths.TunnelConfigPath, text).ConfigureAwait(true);
            if (!write.Success)
            {
                return (false, write.ErrorMessage ?? "Không ghi lại được cấu hình tunnel cũ.", null);
            }

            var start = await _services.WireGuard.StartTunnelAsync(wg, _services.Paths.TunnelConfigPath).ConfigureAwait(true);
            if (!start.Success)
            {
                return (false, start.ErrorMessage ?? "Không khởi động lại được tunnel cũ.", null);
            }

            var handshake = await WaitForHandshakeAsync(oldSession.Keys.PublicKey, DateTimeOffset.UtcNow.AddSeconds(-3), TimeSpan.FromSeconds(10)).ConfigureAwait(true);
            if (!handshake)
            {
                return (false, "Tunnel cũ không có handshake trở lại.", null);
            }

            string? killSwitchError = null;
            if (_killSwitchEnabled)
            {
                var enabled = await EnableKillSwitchForActiveTunnelAsync().ConfigureAwait(true);
                if (!enabled)
                {
                    killSwitchError = "Không bật lại được Kill Switch cho tunnel cũ.";
                }
            }

            return (true, null, killSwitchError);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _services.Logger.Error("Lỗi khi khôi phục tunnel cũ.", ex);
            return (false, "Lỗi không mong đợi khi khôi phục tunnel cũ.", null);
        }
    }

    // ======================= Terminate session =======================

    private async Task TerminateSessionAsync()
    {
        if (!await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        try
        {
            var session = _session;
            if (session is null)
            {
                return;
            }

            var confirmed = await _services.Dialogs.ConfirmAsync(new ConfirmOptions(
                "Kết thúc phiên?",
                $"Phiên {ShortId(session.Envelope.Session.Id)} sẽ bị thu hồi trên backend và tunnel (nếu đang kết nối) sẽ ngắt ngay. " +
                "Bạn sẽ cần Khởi tạo vốn lại để tạo phiên mới. Tiếp tục?",
                "Kết thúc phiên",
                "Hủy",
                true,
                "\uE74D")).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }

            SetPhase(ClientPhase.Terminating);
            _operationDetail = string.Empty;
            _services.Logger.Info($"Đang kết thúc phiên {session.Envelope.Session.Id}…");
            var outcome = await CleanupLocalAsync("kết thúc phiên").ConfigureAwait(true);
            ClearConnectedRuntime();

            var revoke = await RevokeOnBackendAsync(session).ConfigureAwait(true);
            if (revoke.Success)
            {
                _services.Logger.Info($"Đã thu hồi phiên {session.Envelope.Session.Id} trên backend.");
                ClearSession();
                SetPhase(ClientPhase.Disconnected);
                _ticker.Stop();
                if (outcome.Success)
                {
                    _services.Logger.Info("Đã dọn dẹp tunnel, tuyến bypass và Kill Switch. Mạng vật lý đã được khôi phục.");
                    ShowNotification("Đã kết thúc phiên và khôi phục mạng.", NotificationKind.Success);
                }
                else
                {
                    _services.Logger.Error("Chưa dọn sạch cấu hình mạng sau khi kết thúc phiên: " + outcome.Error);
                    ShowNotification("Đã thu hồi phiên nhưng chưa dọn sạch cấu hình mạng; SUZ VPN sẽ tiếp tục thử lại.", NotificationKind.Error);
                    EnsureSessionTicker();
                }

                return;
            }

            _services.Logger.Error($"Không thu hồi được phiên trên backend: {revoke.Error}");
            if (session.Remaining <= TimeSpan.Zero)
            {
                ClearSession();
                SetPhase(ClientPhase.Disconnected);
                EnsureSessionTicker();
                _services.Logger.Warn("Phiên đã hết hạn nên backend sẽ tự dọn; đã xóa phiên khỏi máy này.");
                ShowNotification(outcome.Success
                    ? "Phiên đã hết hạn và được xóa khỏi máy này."
                    : "Phiên đã hết hạn và được xóa khỏi máy này, nhưng chưa dọn sạch cấu hình mạng; SUZ VPN sẽ tiếp tục thử lại.",
                    outcome.Success ? NotificationKind.Warning : NotificationKind.Error);
                return;
            }

            _operationDetail = string.Empty;
            SetPhase(ClientPhase.Ready);
            EnsureSessionTicker();
            ShowNotification($"Không thu hồi được phiên trên backend ({revoke.Error}). Tunnel đã ngắt; phiên vẫn còn hiệu lực đến khi hết hạn. Hãy thử lại.", NotificationKind.Error);
        }
        finally
        {
            NotifyStateChanged();
            _operationLock.Release();
        }
    }

    // ======================= Session expiry =======================

    private async Task ExpireCurrentSessionAsync()
    {
        if (_expiryInProgress || !await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        _expiryInProgress = true;
        NotifyStateChanged();
        try
        {
            var session = _session;
            if (session is null || session.Remaining > TimeSpan.Zero)
            {
                return;
            }

            _services.Logger.Warn("Phiên đã hết hạn. Đang ngắt kết nối và dọn dẹp…");
            if (_phase == ClientPhase.Connected)
            {
                SetPhase(ClientPhase.Disconnecting);
            }

            var outcome = await CleanupLocalAsync("phiên hết hạn").ConfigureAwait(true);
            ClearConnectedRuntime();
            var revoke = await RevokeOnBackendAsync(session).ConfigureAwait(true);
            if (!revoke.Success)
            {
                _services.Logger.Warn($"Không thu hồi được phiên hết hạn trên backend ({revoke.Error}); backend sẽ tự dọn.");
            }

            ClearSession();
            SetPhase(ClientPhase.Disconnected);
            _ticker.Stop();
            if (!outcome.Success)
            {
                _services.Logger.Error("Chưa dọn sạch cấu hình mạng khi phiên hết hạn: " + outcome.Error);
                EnsureSessionTicker();
            }

            _services.Logger.Info("Phiên đã hết hạn; tunnel đã ngắt và mạng vật lý được khôi phục.");
            ShowNotification(
                outcome.Success
                    ? "Phiên đã hết hạn. SUZ VPN đã ngắt kết nối và khôi phục mạng."
                    : "Phiên đã hết hạn. Đã ngắt tunnel nhưng chưa dọn sạch hoàn toàn cấu hình mạng; sẽ tiếp tục thử lại.",
                NotificationKind.Warning);
        }
        finally
        {
            _expiryInProgress = false;
            NotifyStateChanged();
            if (_session is not null || _runtimeState is not null)
            {
                EnsureSessionTicker();
            }
        }
    }

    // ======================= Local cleanup / recovery =======================

    private async Task<LocalCleanupOutcome> CleanupLocalAsync(string reason)
    {
        var state = _runtimeState ?? _services.RuntimeState.Load();
        var errors = new List<string>();
        var wg = _wireGuard ?? _services.WireGuard.DetectInstallation(_config.WireGuardDirectory);

        // 1) Stop the tunnel first. Never touch routes or firewall while it may still be running.
        OperationResult stop = OperationResult.Fail("chưa thử");
        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                stop = await _services.WireGuard.StopTunnelAsync(wg).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                stop = OperationResult.Fail("Lỗi không mong đợi khi ngắt tunnel: " + ex.Message);
            }

            if (stop.Success)
            {
                break;
            }

            await Task.Delay(300).ConfigureAwait(true);
        }

        if (!stop.Success)
        {
            _services.Logger.Error($"Không ngắt được tunnel service ({reason}): {stop.ErrorMessage}");
            return new LocalCleanupOutcome(false, false, stop.ErrorMessage ?? "Không ngắt được tunnel service.");
        }

        // 2) Remove the configuration file containing the private key and preshared key.
        var delete = _services.WireGuard.DeleteConfigFile(_services.Paths.TunnelConfigPath);
        if (!delete.Success)
        {
            errors.Add(delete.ErrorMessage ?? "Không xóa được cấu hình tunnel.");
        }

        // 3) Restore firewall defaults and remove our rules.
        if (state is not null && state.KillSwitchApplied)
        {
            var disabled = await DisableKillSwitchWithRetryAsync(state).ConfigureAwait(true);
            if (disabled.Success)
            {
                state.KillSwitchApplied = false;
                state.FirewallProfiles = new List<FirewallProfileBackup>();
                _killSwitchLive = false;
            }
            else
            {
                var detail = string.Join("; ", disabled.Errors.Take(3));
                errors.Add("Không khôi phục được Windows Firewall: " + detail);
                _services.Logger.Error($"Kill Switch chưa được gỡ ({reason}): {detail}");
            }

            _runtimeState = state;
            PersistRuntimeState();
        }

        // 4) Remove only the /32 bypass routes recorded in our state.
        if (state is not null && state.BypassRoutes.Count > 0)
        {
            var routes = state.BypassRoutes.Select(RuntimeStateStore.ToBypass).ToList();
            RouteApplyResult removal;
            try
            {
                removal = await _services.Routing.RemoveBypassRoutesAsync(routes).ConfigureAwait(true);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                removal = new RouteApplyResult(false, Array.Empty<BypassRoute>(), routes.Select(r => r.DestinationIp).ToArray(), ex.Message);
            }

            if (removal.Success)
            {
                state.BypassRoutes = new List<RouteRecord>();
            }
            else
            {
                var removed = new HashSet<string>(removal.Applied.Select(r => r.DestinationIp), StringComparer.Ordinal);
                state.BypassRoutes = state.BypassRoutes
                    .Where(r => !removed.Contains(r.DestinationIp))
                    .ToList();
                errors.Add(removal.ErrorMessage ?? "Không gỡ được tuyến bypass.");
                _services.Logger.Error($"Không gỡ được tuyến bypass ({reason}): {removal.ErrorMessage}");
            }

            _runtimeState = state;
            PersistRuntimeState();
        }

        if (state is not null && errors.Count == 0)
        {
            _runtimeState = null;
            _services.RuntimeState.Clear();
            return new LocalCleanupOutcome(true, true, null);
        }

        if (state is not null && errors.Count > 0)
        {
            // Keep everything that failed so the idle ticker retries it; the next launch also replays it.
            _runtimeState = state;
            PersistRuntimeState();
        }

        return new LocalCleanupOutcome(errors.Count == 0, true, errors.Count == 0 ? null : string.Join(" ", errors));
    }

    private void ClearConnectedRuntime()
    {
        _activeConnection = null;
        _physicalSnapshot = null;
        _rdpPeers.Clear();
        _protectedIps.Clear();
        _endpointIps.Clear();
        _currentPublicIp = null;
        _rdpProtectedCount = 0;
        _bypassRouteCount = 0;
        _killSwitchLive = false;
        ResetTransferRates();
    }

    private void ClearSession()
    {
        _session = null;
        _jobStatus = null;
        _operationDetail = string.Empty;
    }

    private void ResetTransferRates()
    {
        _downloadRate = 0;
        _uploadRate = 0;
        _lastRxBytes = 0;
        _lastTxBytes = 0;
        _lastTransferSampleAt = default;
        _lastPingAt = DateTimeOffset.MinValue;
        _pingMs = null;
        OnPropertyChanged(nameof(DownloadRateText));
        OnPropertyChanged(nameof(UploadRateText));
        OnPropertyChanged(nameof(TransferSummaryText));
        OnPropertyChanged(nameof(RxSummaryText));
        OnPropertyChanged(nameof(TxSummaryText));
        OnPropertyChanged(nameof(PingText));
    }

    private void PersistRuntimeState()
    {
        if (_runtimeState is null)
        {
            _services.RuntimeState.Clear();
            return;
        }

        try
        {
            _services.RuntimeState.Save(_runtimeState);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _services.Logger.Error("Không ghi được tệp trạng thái mạng tạm thời.", ex);
        }
    }

    // ======================= Misc helpers =======================

    private async Task<(bool Success, List<string> Ips, string? Error)> ResolveEndpointIpsAsync(string endpoint)
    {
        if (!WireGuardConfigBuilder.TryParseEndpoint(endpoint, out var host, out _))
        {
            return (false, new List<string>(), "Endpoint VPN không hợp lệ.");
        }

        if (IPAddress.TryParse(host, out var literal))
        {
            if (literal.AddressFamily != AddressFamily.InterNetwork)
            {
                return (false, new List<string>(), "Endpoint IPv6 chưa được hỗ trợ; cần endpoint IPv4.");
            }

            return (true, new List<string> { literal.ToString() }, null);
        }

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host).WaitAsync(TimeSpan.FromSeconds(6)).ConfigureAwait(true);
            var ips = addresses
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => a.ToString())
                .Distinct(StringComparer.Ordinal)
                .ToList();
            return ips.Count > 0
                ? (true, ips, null)
                : (false, new List<string>(), $"Tên miền endpoint '{host}' không có bản ghi IPv4.");
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException or ArgumentException)
        {
            return (false, new List<string>(), $"Không phân giải được endpoint '{host}'.");
        }
    }

    private static int GetEndpointPort(string endpoint)
    {
        return WireGuardConfigBuilder.TryParseEndpoint(endpoint, out _, out var port) ? port : 51820;
    }

    private static WireGuardConnectionInfo CloneConnection(WireGuardConnectionInfo source, string endpoint) => new()
    {
        Protocol = source.Protocol,
        Endpoint = endpoint,
        ServerPublicKey = source.ServerPublicKey,
        ClientAddress = source.ClientAddress,
        AllowedIps = source.AllowedIps.ToList(),
        Dns = source.Dns.ToList(),
        PresharedKey = source.PresharedKey,
        Mtu = source.Mtu,
        PersistentKeepalive = source.PersistentKeepalive
    };

    private async Task<bool> WaitForHandshakeAsync(string clientPublicKey, DateTimeOffset? minUnix, TimeSpan timeout)
    {
        var wg = _wireGuard;
        if (wg is null)
        {
            return false;
        }

        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            var status = await _services.WireGuard.QueryStatusAsync(clientPublicKey, wg).ConfigureAwait(true);
            if (status.Running && status.LatestHandshakeUnix is > 0)
            {
                var handshakeAt = status.LatestHandshakeUnix.Value;
                var meetsMinimum = minUnix is null || handshakeAt >= minUnix.Value.ToUnixTimeSeconds() - 2;
                if (meetsMinimum && status.HasRecentHandshake(DateTimeOffset.UtcNow, TimeSpan.FromMinutes(10)))
                {
                    return true;
                }
            }

            await Task.Delay(400).ConfigureAwait(true);
        }

        return false;
    }

    private async Task<string?> VerifyPublicIpAsync(int attempts)
    {
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            var service = _services.PublicIpFactory(_config.IpCheckUrl);
            var ip = await service.TryGetPublicIpAsync().ConfigureAwait(true);
            if (!string.IsNullOrWhiteSpace(ip))
            {
                return ip;
            }

            if (attempt < attempts)
            {
                await Task.Delay(700).ConfigureAwait(true);
            }
        }

        return null;
    }

    private void RememberSessionRoute(string sessionId, string transport, string? backendUrl)
    {
        _sessionTransports[sessionId] = transport;
        if (string.Equals(transport, ApiModes.Direct, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(backendUrl))
        {
            _sessionBackendUrls[sessionId] = backendUrl;
        }
        else
        {
            _sessionBackendUrls.Remove(sessionId);
        }

        if (_sessionTransports.Count > 24)
        {
            var currentId = _session?.Envelope.Session.Id;
            var staleIds = _sessionTransports.Keys
                .Where(k => k != currentId && k != sessionId)
                .Take(_sessionTransports.Count - 24)
                .ToList();
            foreach (var staleId in staleIds)
            {
                _sessionTransports.Remove(staleId);
                _sessionBackendUrls.Remove(staleId);
            }
        }
    }

    private async Task<(bool Success, string? Error)> RevokeOnBackendAsync(ClientSessionContext session)
    {
        try
        {
            var config = _config.Clone().Normalize();
            var sessionId = session.Envelope.Session.Id;
            var transport = _sessionTransports.TryGetValue(sessionId, out var knownTransport)
                ? knownTransport
                : _sessionTransport;

            if (string.Equals(transport, ApiModes.GitHub, StringComparison.OrdinalIgnoreCase))
            {
                var githubToken = _services.Credentials.GetSecret(SuzVpnConstants.GitHubTokenCredentialKey);
                if (string.IsNullOrWhiteSpace(githubToken))
                {
                    return (false, "Chưa lưu GitHub token");
                }

                using var github = new GitHubActionsClient(new GitHubClientOptions
                {
                    Owner = config.GitHubOwner,
                    Repo = config.GitHubRepo,
                    Ref = config.GitHubRef,
                    WorkflowFile = config.GitHubWorkflowFile,
                    ApiBaseUrl = config.GitHubApiBaseUrl
                }, githubToken);
                var timeout = TimeSpan.FromSeconds(Math.Clamp(config.GitHubTimeoutSeconds, 30, 90));
                var revoker = new GitHubSessionRevoker(github, timeout, TimeSpan.FromSeconds(2));
                var progress = new Progress<ProvisionProgress>(p => _services.Logger.Info($"[{JobLabel(p.JobStatus)}] {p.Message}"));
                await revoker.RevokeAsync(sessionId, progress).ConfigureAwait(true);
                _sessionTransports.Remove(sessionId);
                _sessionBackendUrls.Remove(sessionId);
                return (true, null);
            }

            var token = _services.Credentials.GetSecret(SuzVpnConstants.ApiTokenCredentialKey);
            if (string.IsNullOrWhiteSpace(token))
            {
                return (false, "Chưa lưu API token");
            }

            using var api = new SessionApiClient(
                _sessionBackendUrls.TryGetValue(sessionId, out var backendUrl) ? backendUrl : config.BackendUrl,
                token);
            await api.RevokeSessionAsync(sessionId).ConfigureAwait(true);
            _sessionBackendUrls.Remove(sessionId);
            _sessionTransports.Remove(sessionId);
            return (true, null);
        }
        catch (ProvisioningException ex)
        {
            return (false, ex.UserMessage);
        }
        catch (ApiException ex)
        {
            return (false, ex.UserMessage);
        }
        catch (NetworkRequestException ex)
        {
            return (false, ex.UserMessage);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (false, ex.Message);
        }
    }

    private async Task TryRevokeQuietAsync(ClientSessionContext session, string reason)
    {
        var result = await RevokeOnBackendAsync(session).ConfigureAwait(true);
        if (result.Success)
        {
            _services.Logger.Info($"Đã thu hồi phiên {session.Envelope.Session.Id} ({reason}).");
        }
        else
        {
            _services.Logger.Warn($"Không thu hồi được phiên {session.Envelope.Session.Id} ({reason}): {result.Error}. Phiên sẽ tự hết hạn.");
        }
    }

    private static string ShortId(string id)
    {
        if (string.IsNullOrEmpty(id) || id.Length <= 18)
        {
            return id;
        }

        return string.Concat(id.AsSpan(0, 10), "…", id.AsSpan(id.Length - 6));
    }
}
