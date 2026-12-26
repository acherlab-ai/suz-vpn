using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Windows.Media;
using SuzVpn.Core;
using SuzVpn.Core.Api;
using SuzVpn.Core.GitHub;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Models;
using SuzVpn.Core.Provisioning;
using SuzVpn.Core.Security;
using SuzVpn.Core.Crypto;
using SuzVpn.Core.Networking;
using SuzVpn.Client.Services;

namespace SuzVpn.Client.ViewModels;

public enum ClientPhase
{
    Disconnected,
    Provisioning,
    Ready,
    Connecting,
    Connected,
    Disconnecting,
    RotatingIp,
    Terminating
}

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private static readonly Brush NeutralBrush = Freeze("#8FA7C4");
    private static readonly Brush CyanBrush = Freeze("#38BDF8");
    private static readonly Brush SuccessBrush = Freeze("#34D399");
    private static readonly Brush WarningBrush = Freeze("#FBBF24");
    private static readonly Brush DangerBrush = Freeze("#F87171");

    private readonly ClientServices _services;
    private readonly SynchronizationContext _uiContext;
    private readonly SemaphoreSlim _operationLock = new(1, 1);
    private readonly System.Windows.Threading.DispatcherTimer _ticker;
    private readonly System.Windows.Threading.DispatcherTimer _notificationTimer;

    private AppConfig _config = new();
    private ClientSessionContext? _session;
    private RuntimeState? _runtimeState;
    private WireGuardInstallation? _wireGuard;
    private WireGuardConnectionInfo? _activeConnection;
    private RouteSnapshot? _physicalSnapshot;
    private List<string> _protectedIps = new();
    private List<string> _endpointIps = new();
    private string? _currentPublicIp;
    private long? _pingMs;
    private double _downloadRate;
    private double _uploadRate;
    private long _lastRxBytes;
    private long _lastTxBytes;
    private DateTimeOffset _lastTransferSampleAt;
    private string _operationDetail = string.Empty;
    private string? _jobStatus;
    private string _sessionTransport = ApiModes.Direct;
    private ClientPhase _phase = ClientPhase.Disconnected;
    private bool _killSwitchEnabled;
    private bool _killSwitchLive;
    private bool _killSwitchBusy;
    private int _rdpProtectedCount;
    private int _bypassRouteCount;
    private bool _isRecovering;
    private bool _tickBusy;
    private bool _pingBusy;
    private bool _expiryInProgress;
    private bool _speedTestRunning;
    private int _consecutiveUnhealthy;
    private DateTimeOffset _lastPingAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastCleanupRetryAt = DateTimeOffset.MinValue;
    private string _notificationMessage = string.Empty;
    private NotificationKind _notificationKind = NotificationKind.Info;
    private bool _notificationVisible;
    private bool _disposed;

    public MainViewModel(ClientServices services)
    {
        _services = services ?? throw new ArgumentNullException(nameof(services));
        _uiContext = SynchronizationContext.Current ?? new System.Windows.Threading.DispatcherSynchronizationContext(System.Windows.Threading.Dispatcher.CurrentDispatcher);
        _services.Logger.EntryWritten += OnLogEntry;

        PrimaryCtaCommand = new AsyncRelayCommand(OnPrimaryCtaAsync, () => CanOperate, ex => HandleCommandError("thao tác chính", ex));
        ChangeIpCommand = new AsyncRelayCommand(ChangeIpAsync, () => CanChangeIp, ex => HandleCommandError("đổi IP", ex));
        TerminateSessionCommand = new AsyncRelayCommand(TerminateSessionAsync, () => CanTerminate, ex => HandleCommandError("kết thúc phiên", ex));
        ToggleKillSwitchCommand = new AsyncRelayCommand(ToggleKillSwitchAsync, () => CanToggleKillSwitch, ex => HandleCommandError("bật/tắt Kill Switch", ex));
        RunSpeedTestCommand = new AsyncRelayCommand(RunSpeedTestAsync, () => CanRunSpeedTest, ex => HandleCommandError("đo tốc độ", ex));
        ClearLogCommand = new RelayCommand(ClearLog);

        _ticker = new System.Windows.Threading.DispatcherTimer(System.Windows.Threading.DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _ticker.Tick += OnTickerTick;

        _notificationTimer = new System.Windows.Threading.DispatcherTimer(System.Windows.Threading.DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromSeconds(6)
        };
        _notificationTimer.Tick += (_, _) =>
        {
            _notificationTimer.Stop();
            NotificationVisible = false;
        };
    }

    public ObservableCollection<ActivityLogItem> ActivityLog { get; } = new();

    public AsyncRelayCommand PrimaryCtaCommand { get; }
    public AsyncRelayCommand ChangeIpCommand { get; }
    public AsyncRelayCommand TerminateSessionCommand { get; }
    public AsyncRelayCommand ToggleKillSwitchCommand { get; }
    public AsyncRelayCommand RunSpeedTestCommand { get; }
    public RelayCommand ClearLogCommand { get; }

    // ---------- Derived state properties ----------
    public ClientPhase Phase => _phase;
    public bool IsConnected => _phase == ClientPhase.Connected;
    public bool HasSession => _session is not null;
    public bool IsBusy => _phase is ClientPhase.Provisioning or ClientPhase.Connecting or ClientPhase.Disconnecting or ClientPhase.RotatingIp or ClientPhase.Terminating;
    public bool IsRecovering => _isRecovering;
    public bool CanOperate => !IsBusy && !_isRecovering && !_expiryInProgress && !_disposed;
    public bool CanChangeIp => _phase == ClientPhase.Connected && !_isRecovering && !_expiryInProgress && !_disposed;
    public bool CanTerminate => _session is not null && !IsBusy && !_isRecovering && !_expiryInProgress && !_disposed;
    public bool CanToggleKillSwitch => !IsBusy && !_isRecovering && !_expiryInProgress && !_killSwitchBusy && !_disposed;
    public bool CanRunSpeedTest => _phase == ClientPhase.Connected && !IsBusy && !_isRecovering && !_expiryInProgress && !_speedTestRunning && !_disposed;
    public bool SettingsEnabled => !IsBusy && !_isRecovering && !_expiryInProgress && !_disposed && _session is null && _runtimeState is null;
    public bool NeedsAttentionOnClose => IsBusy || _isRecovering || _expiryInProgress || IsConnected || _runtimeState is not null;

    public string VersionText => "v" + SuzVpnConstants.Version;

    public string StateHeadline => _phase switch
    {
        ClientPhase.Provisioning => "Đang khởi tạo phiên",
        ClientPhase.Ready => "Phiên đã sẵn sàng",
        ClientPhase.Connecting => "Đang kết nối…",
        ClientPhase.Connected => "Đang bảo vệ",
        ClientPhase.Disconnecting => "Đang ngắt kết nối…",
        ClientPhase.RotatingIp => "Đang đổi IP…",
        ClientPhase.Terminating => "Đang kết thúc phiên…",
        _ => "Chưa kết nối"
    };

    public string StateSubtitle => _phase switch
    {
        ClientPhase.Provisioning => NonEmptyOr(_operationDetail, "Đang gửi yêu cầu tới backend SUZ VPN…"),
        ClientPhase.Ready => "Phiên còn hiệu lực. Nhấn Kết nối để mở tunnel WireGuard trên máy này.",
        ClientPhase.Connecting => NonEmptyOr(_operationDetail, "Đang dựng tunnel và xác minh IP công khai qua VPS…"),
        ClientPhase.Connected => "Lưu lượng IPv4 được mã hóa qua WireGuard tới VPS tự quản của SUZ VPN.",
        ClientPhase.Disconnecting => "Đang tháo tunnel; phiên làm việc trên backend được giữ nguyên.",
        ClientPhase.RotatingIp => NonEmptyOr(_operationDetail, "Đang tạo phiên mới trước khi thay tunnel hiện tại…"),
        ClientPhase.Terminating => "Đang ngắt tunnel và thu hồi phiên trên backend…",
        _ => "Khởi tạo vốn để tạo phiên WireGuard mới trên VPS SUZ VPN."
    };

    public string StatusBadgeText => _phase switch
    {
        ClientPhase.Connected => "ĐANG BẢO VỆ",
        ClientPhase.Ready => "SẴN SÀNG",
        ClientPhase.Disconnected => "CHƯA KẾT NỐI",
        _ => "ĐANG XỬ LÝ"
    };

    public Brush StatusAccentBrush => _phase switch
    {
        ClientPhase.Connected => SuccessBrush,
        ClientPhase.Ready => CyanBrush,
        ClientPhase.Disconnected => NeutralBrush,
        _ => WarningBrush
    };

    public string PrimaryCtaText => _phase switch
    {
        ClientPhase.Provisioning => "Đang khởi tạo…",
        ClientPhase.Connecting => "Đang kết nối…",
        ClientPhase.Disconnecting => "Đang ngắt kết nối…",
        ClientPhase.RotatingIp => "Đang đổi IP…",
        ClientPhase.Terminating => "Đang kết thúc…",
        ClientPhase.Ready => "Kết nối",
        ClientPhase.Connected => "Ngắt kết nối",
        _ => "Khởi tạo vốn"
    };

    public string PrimaryCtaGlyph => _phase switch
    {
        ClientPhase.Ready => "\uE768",
        ClientPhase.Connected => "\uE71A",
        ClientPhase.Disconnected => "\uE945",
        _ => "\uE895"
    };

    public string SessionIdText => _session?.Envelope.Session.Id ?? "—";
    public string ExitIpText => _session?.Envelope.Session.ExitIp ?? "—";
    public string ModeText => _session is not null
        ? (_sessionTransport == ApiModes.GitHub ? "GitHub Actions" : "API trực tiếp")
        : (_config.IsGitHubMode ? "GitHub Actions" : "API trực tiếp");
    public string JobStatusText => _session is null && !_config.IsGitHubMode
        ? "Trực tiếp"
        : (!string.IsNullOrWhiteSpace(_jobStatus) ? _jobStatus! : (_config.IsGitHubMode ? "—" : "Trực tiếp"));

    public string RemainingText => _session is null ? "00:00:00" : ThroughputFormatter.FormatDuration(_session.Remaining);
    public double RemainingFraction
    {
        get
        {
            if (_session is null || _session.Envelope.Session.TtlSeconds <= 0)
            {
                return 0;
            }

            return Math.Clamp(_session.Remaining.TotalSeconds / _session.Envelope.Session.TtlSeconds, 0, 1);
        }
    }

    public string ExpiryText => _session is null ? "—" : (DateTimeOffset.Now + _session.Remaining).ToString("HH:mm dd/MM");

    public string EndpointText => _activeConnection?.Endpoint ?? _session?.Envelope.Connection?.Endpoint ?? "—";
    public string TunnelAddressText => _activeConnection?.ClientAddress ?? "—";
    public string ProtocolText => "WireGuard";

    public string PublicIpText => string.IsNullOrWhiteSpace(_currentPublicIp) ? "—" : _currentPublicIp!;
    public string PingText => ThroughputFormatter.FormatLatency(_pingMs);
    public string DownloadRateText => ThroughputFormatter.FormatRate(_downloadRate);
    public string UploadRateText => ThroughputFormatter.FormatRate(_uploadRate);
    public string TransferSummaryText => $"{ThroughputFormatter.FormatBytes(_lastRxBytes)} nhận · {ThroughputFormatter.FormatBytes(_lastTxBytes)} gửi";
    public string RxSummaryText => $"{ThroughputFormatter.FormatBytes(_lastRxBytes)} nhận";
    public string TxSummaryText => $"{ThroughputFormatter.FormatBytes(_lastTxBytes)} gửi";

    public bool KillSwitchEnabled => _killSwitchEnabled;
    public bool KillSwitchLive => _killSwitchLive;
    public string KillSwitchStateText => _killSwitchLive
        ? "Đang bật · default outbound Block"
        : (_killSwitchEnabled ? "Sẽ bật khi kết nối" : "Đang tắt");
    public string KillSwitchBadgeText => _killSwitchLive ? "ACTIVE" : (_killSwitchEnabled ? "ARMED" : "OFF");

    public string RdpProtectionText => IsConnected
        ? (_rdpProtectedCount > 0
            ? $"Đang bảo toàn {_rdpProtectedCount} kết nối RDP 3389 qua NIC vật lý."
            : "Không có phiên RDP đang hoạt động; tunnel không chạm TCP 3389.")
        : "Chưa áp dụng — sẽ khóa tuyến /32 cho RDP 3389 trước khi bật tunnel.";

    public string BypassRoutesText => IsConnected
        ? $"{_bypassRouteCount} tuyến /32 qua NIC vật lý"
        : "Chưa có tuyến bypass";

    public string NetworkShieldText => _killSwitchLive && IsConnected
        ? "Đã xác minh IP công khai thực tế khớp với IP thoát của phiên."
        : "Chỉ báo kết nối sau khi IP công khai thực tế khớp IP thoát của phiên.";

    // ---------- Notification / snackbar ----------
    public bool NotificationVisible
    {
        get => _notificationVisible;
        private set => SetProperty(ref _notificationVisible, value);
    }

    public string NotificationMessage
    {
        get => _notificationMessage;
        private set => SetProperty(ref _notificationMessage, value);
    }

    public NotificationKind NotificationKind
    {
        get => _notificationKind;
        private set
        {
            if (SetProperty(ref _notificationKind, value))
            {
                OnPropertyChanged(nameof(NotificationBrush));
                OnPropertyChanged(nameof(NotificationGlyph));
            }
        }
    }

    public Brush NotificationBrush => NotificationKind switch
    {
        NotificationKind.Success => SuccessBrush,
        NotificationKind.Warning => WarningBrush,
        NotificationKind.Error => DangerBrush,
        _ => CyanBrush
    };

    public string NotificationGlyph => NotificationKind switch
    {
        NotificationKind.Success => "\uE73E",
        NotificationKind.Warning => "\uE7BA",
        NotificationKind.Error => "\uE783",
        _ => "\uE946"
    };

    // ---------- Lifecycle ----------
    public async Task InitializeAsync()
    {
        if (_isPreview)
        {
            return;
        }

        _config = _services.ConfigStore.Load();
        if (_services.ConfigStore.LastLoadError is not null)
        {
            _services.Logger.Warn("Không đọc được tệp cấu hình; đang dùng cấu hình mặc định.");
        }

        _killSwitchEnabled = _config.KillSwitchEnabled;
        _wireGuard = _services.WireGuard.DetectInstallation(_config.WireGuardDirectory);
        _services.Logger.Info($"SUZ VPN {VersionText} đã khởi động.");
        if (!_wireGuard.IsInstalled)
        {
            _services.Logger.Warn(_wireGuard.Message);
        }

        NotifyStateChanged();

        // Roll back any routes / firewall rules / tunnel left behind by a previous crash or forced exit.
        var pending = _services.RuntimeState.Load();
        if (pending is not null)
        {
            _runtimeState = pending;
            _services.Logger.Warn("Phát hiện thay đổi mạng chưa được dọn dẹp từ lần chạy trước. Đang khôi phục…");
            var cleaned = await CleanupLocalAsync("khôi phục sau lần chạy trước").ConfigureAwait(true);
            if (cleaned.Success)
            {
                _services.Logger.Info("Đã khôi phục định tuyến và Windows Firewall về trạng thái bình thường.");
            }
            else
            {
                ShowNotification("Chưa khôi phục xong cấu hình mạng cũ. SUZ VPN sẽ tiếp tục thử lại trước khi kết nối.", NotificationKind.Error);
            }
        }
        else
        {
            // Defensive: remove an orphaned rule group (harmless when nothing exists).
            var orphan = await _services.KillSwitch.DisableAsync(null).ConfigureAwait(true);
            if (!orphan.Success)
            {
                _services.Logger.Debug("Không có quy tắc Kill Switch cũ nào cần dọn (hoặc Windows Firewall chưa sẵn sàng).");
            }
        }

        NotifyStateChanged();
    }

    /// <summary>Reloads settings saved by the Settings window and refreshes derived labels.</summary>
    public void ReloadConfigFromStore()
    {
        var previous = _config;
        _config = _services.ConfigStore.Load();
        // While connected, the live kill switch state is authoritative for the toggle.
        if (_phase is not ClientPhase.Connected)
        {
            _killSwitchEnabled = _config.KillSwitchEnabled;
        }
        else
        {
            _config.KillSwitchEnabled = _killSwitchEnabled;
        }

        _wireGuard = _services.WireGuard.DetectInstallation(_config.WireGuardDirectory);
        if (previous.SessionTtlSeconds != _config.SessionTtlSeconds || previous.ApiMode != _config.ApiMode)
        {
            _services.Logger.Info("Cài đặt đã thay đổi; thông số mới áp dụng cho lần tạo phiên tiếp theo.");
        }

        NotifyStateChanged();
    }

    public async Task<bool> ShutdownFromWindowAsync()
    {
        // Closing the app keeps the backend session (it expires on its own) but always removes local tunnel,
        // firewall rules and routes. Returns true when the window may close.
        if (_isPreview)
        {
            return true;
        }

        if (IsBusy || _isRecovering || _expiryInProgress)
        {
            ShowNotification("SUZ VPN đang xử lý một thao tác. Vui lòng đợi hoàn tất rồi đóng lại.", NotificationKind.Warning);
            return false;
        }

        if (_phase == ClientPhase.Connected || _runtimeState is not null)
        {
            if (_phase == ClientPhase.Connected)
            {
                SetPhase(ClientPhase.Disconnecting);
            }

            var outcome = await CleanupLocalAsync("đóng ứng dụng").ConfigureAwait(true);
            if (outcome.Success)
            {
                ClearConnectedRuntime();
                _services.Logger.Info("Đã ngắt tunnel và khôi phục mạng trước khi đóng ứng dụng.");
                if (_session is not null)
                {
                    _services.Logger.Info("Phiên vẫn được giữ trên backend và sẽ tự hết hạn theo thời hạn phiên.");
                }

                SetPhase(_session is not null ? ClientPhase.Ready : ClientPhase.Disconnected);
                _ticker.Stop();
                return true;
            }

            // When a cleanup fails before the tunnel is stopped, the tunnel is still active: never present it as Ready.
            if (!outcome.TunnelStopped)
            {
                SetPhase(_session is not null ? ClientPhase.Connected : ClientPhase.Disconnected);
                EnsureSessionTicker();
                ShowNotification("Không ngắt được tunnel WireGuard nên chưa thể đóng ứng dụng. Tunnel vẫn đang hoạt động; hãy thử lại.", NotificationKind.Error);
                return false;
            }

            SetPhase(_session is not null ? ClientPhase.Ready : ClientPhase.Disconnected);
            EnsureSessionTicker();
            ShowNotification("Chưa dọn sạch cấu hình mạng nên chưa thể đóng an toàn. Hãy thử lại.", NotificationKind.Error);
            return false;
        }

        _ticker.Stop();
        return true;
    }

    private Task OnPrimaryCtaAsync()
    {
        return _phase switch
        {
            ClientPhase.Disconnected => ProvisionAsync(),
            ClientPhase.Ready => ConnectAsync(),
            ClientPhase.Connected => DisconnectAsync(),
            _ => Task.CompletedTask
        };
    }

    private async Task ProvisionAsync()
    {
        if (!await _operationLock.WaitAsync(0).ConfigureAwait(true))
        {
            return;
        }

        try
        {
            if (_phase != ClientPhase.Disconnected)
            {
                return;
            }

            SetPhase(ClientPhase.Provisioning);
            _operationDetail = string.Empty;
            _jobStatus = null;
            _services.Logger.Info("Bắt đầu khởi tạo vốn: yêu cầu phiên VPN mới" + (_config.IsGitHubMode ? " qua GitHub Actions." : " tới backend."));
            NotifyStateChanged();

            try
            {
                var context = await ProvisionSessionCoreAsync(
                    excludeExitIp: null,
                    onProgress: HandleProvisionProgress).ConfigureAwait(true);

                _session = context;
                _sessionTransport = _config.IsGitHubMode ? ApiModes.GitHub : ApiModes.Direct;
                _jobStatus = context.JobStatus;
                _operationDetail = string.Empty;
                ResetTransferRates();
                SetPhase(ClientPhase.Ready);
                _services.Logger.Info($"Đã tạo phiên {context.Envelope.Session.Id} · IP thoát {context.Envelope.Session.ExitIp} · hạn {ThroughputFormatter.FormatDuration(context.Remaining)}.");
                if (_config.IsGitHubMode)
                {
                    _services.Logger.Info($"GitHub Actions job: {context.JobStatus} · Phiên đã active trên backend.");
                }

                ShowNotification("Đã khởi tạo vốn. Nhấn Kết nối để bật tunnel WireGuard.", NotificationKind.Success);
                EnsureSessionTicker();
            }
            catch (ProvisioningException ex)
            {
                _services.Logger.Error($"Khởi tạo vốn thất bại: {ex.UserMessage}");
                if (!string.IsNullOrWhiteSpace(ex.JobStatus))
                {
                    _jobStatus = ex.JobStatus;
                }

                SetPhase(ClientPhase.Disconnected);
                ShowNotification($"Không thể khởi tạo vốn: {ex.UserMessage}", NotificationKind.Error);
            }
            catch (Exception ex) when (ex is ApiException or NetworkRequestException or CredentialStoreException or ArgumentException or InvalidOperationException)
            {
                _services.Logger.Error("Khởi tạo vốn thất bại.", ex);
                SetPhase(ClientPhase.Disconnected);
                ShowNotification("Không thể khởi tạo vốn. Chi tiết đã được ghi vào nhật ký.", NotificationKind.Error);
            }
        }
        finally
        {
            NotifyStateChanged();
            _operationLock.Release();
        }
    }

    private async Task<ClientSessionContext> ProvisionSessionCoreAsync(string? excludeExitIp, Action<ProvisionProgress> onProgress)
    {
        var config = _config.Clone().Normalize();
        var githubMode = config.IsGitHubMode;
        var apiToken = githubMode ? null : _services.Credentials.GetSecret(SuzVpnConstants.ApiTokenCredentialKey);
        var githubToken = githubMode ? _services.Credentials.GetSecret(SuzVpnConstants.GitHubTokenCredentialKey) : null;
        var validation = config.ValidateForProvisioning(!string.IsNullOrWhiteSpace(apiToken), !string.IsNullOrWhiteSpace(githubToken));
        if (validation.Count > 0)
        {
            throw new ProvisioningException(string.Join(" ", validation));
        }

        using var api = githubMode ? null : new SessionApiClient(config.BackendUrl, apiToken!);
        using var github = githubMode
            ? new GitHubActionsClient(new GitHubClientOptions
            {
                Owner = config.GitHubOwner,
                Repo = config.GitHubRepo,
                Ref = config.GitHubRef,
                WorkflowFile = config.GitHubWorkflowFile,
                ApiBaseUrl = config.GitHubApiBaseUrl
            }, githubToken!)
            : null;

        var provisioning = new SessionProvisioningService(
            api,
            github,
            config.ApiMode,
            TimeSpan.FromSeconds(config.GitHubTimeoutSeconds),
            TimeSpan.FromSeconds(2));

        // A fresh key pair per session: the private key never leaves this process except into the ACL-restricted config.
        var keys = WireGuardKeys.GenerateKeyPair();
        var requestId = RequestIdGenerator.NewRequestId();
        var label = TruncateLabel(config.SessionLabel);
        var progress = new Progress<ProvisionProgress>(onProgress);

        // GitHub mode adds a one-time X25519 key pair: only its public key goes to the workflow,
        // and the matching private key stays in memory just long enough to decrypt the artifact.
        var sealPrivateKey = githubMode ? X25519.GeneratePrivateKey() : null;
        ProvisionResult result;
        try
        {
            result = await provisioning.ProvisionAsync(new ProvisionRequest
            {
                RequestId = requestId,
                ClientPublicKey = keys.PublicKey,
                TtlSeconds = config.SessionTtlSeconds,
                ExcludeExitIp = excludeExitIp,
                Label = label,
                SealPrivateKey = sealPrivateKey
            }, progress).ConfigureAwait(true);
        }
        finally
        {
            if (sealPrivateKey is not null)
            {
                CryptographicOperations.ZeroMemory(sealPrivateKey);
            }
        }

        SessionProvisioningService.ValidateEnvelope(result.Envelope);
        RememberSessionRoute(result.Envelope.Session.Id, result.Transport, config.BackendUrl);

        return new ClientSessionContext
        {
            Envelope = result.Envelope,
            Keys = keys,
            RequestId = requestId,
            ServerClockOffset = result.Envelope.ServerTime - DateTimeOffset.UtcNow,
            JobStatus = result.JobStatus
        };
    }

    private void HandleProvisionProgress(ProvisionProgress progress)
    {
        _operationDetail = progress.Message;
        if (_phase is ClientPhase.Provisioning or ClientPhase.RotatingIp)
        {
            _jobStatus = progress.JobStatus;
            if (_phase == ClientPhase.Provisioning || _config.IsGitHubMode)
            {
                _services.Logger.Info($"[{JobLabel(progress.JobStatus)}] {progress.Message}");
            }
        }

        OnPropertyChanged(nameof(StateSubtitle));
        OnPropertyChanged(nameof(JobStatusText));
    }

    private static string JobLabel(string jobStatus) => jobStatus switch
    {
        GitHubRunStates.Queued => "Queued",
        GitHubRunStates.InProgress => "In Progress",
        GitHubRunStates.Completed => "Completed",
        GitHubRunStates.Failed => "Failed",
        _ => string.IsNullOrWhiteSpace(jobStatus) ? "API" : jobStatus
    };

    private static string? TruncateLabel(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return null;
        }

        var text = label.Trim();
        return text.Length <= 64 ? text : text[..64];
    }

    // ---------- Kill switch toggle ----------
    private async Task ToggleKillSwitchAsync()
    {
        if (_killSwitchBusy || IsBusy)
        {
            return;
        }

        _killSwitchBusy = true;
        RaiseCommands();
        try
        {
            if (_killSwitchEnabled)
            {
                _killSwitchEnabled = false;
                _config.KillSwitchEnabled = false;
                SaveConfigSafe();
                OnPropertyChanged(nameof(KillSwitchEnabled));

                if (_killSwitchLive && _runtimeState is not null)
                {
                    _services.Logger.Info("Đang tắt Kill Switch…");
                    var disabled = await DisableKillSwitchWithRetryAsync(_runtimeState).ConfigureAwait(true);
                    if (disabled.Success)
                    {
                        _runtimeState.KillSwitchApplied = false;
                        _runtimeState.FirewallProfiles = new List<FirewallProfileBackup>();
                        PersistRuntimeState();
                        _killSwitchLive = false;
                        _services.Logger.Info("Đã tắt Kill Switch; lưu lượng ngoài tunnel được phép trở lại.");
                        ShowNotification("Đã tắt Kill Switch.", NotificationKind.Info);
                    }
                    else
                    {
                        // Put the setting back so UI and disk match reality: the firewall is still blocking.
                        _killSwitchEnabled = true;
                        _config.KillSwitchEnabled = true;
                        SaveConfigSafe();
                        var error = string.Join("; ", disabled.Errors);
                        _services.Logger.Error($"Không tắt được Kill Switch: {error}");
                        ShowNotification("Không tắt được Kill Switch. Hãy thử lại.", NotificationKind.Error);
                    }
                }
                else
                {
                    _services.Logger.Info("Đã tắt Kill Switch trong cài đặt.");
                    ShowNotification("Đã tắt Kill Switch.", NotificationKind.Info);
                }
            }
            else
            {
                _killSwitchEnabled = true;
                _config.KillSwitchEnabled = true;
                SaveConfigSafe();
                OnPropertyChanged(nameof(KillSwitchEnabled));

                if (_phase == ClientPhase.Connected && _activeConnection is not null && _wireGuard is not null)
                {
                    var enabled = await EnableKillSwitchForActiveTunnelAsync().ConfigureAwait(true);
                    if (!enabled)
                    {
                        _killSwitchEnabled = false;
                        _config.KillSwitchEnabled = false;
                        SaveConfigSafe();
                        _services.Logger.Error("Không bật được Kill Switch khi đang kết nối; giữ nguyên trạng thái tắt.");
                        ShowNotification("Không bật được Kill Switch lúc này. Tunnel vẫn hoạt động nhưng không có Kill Switch.", NotificationKind.Error);
                    }
                    else
                    {
                        _services.Logger.Info("Đã bật Kill Switch cho tunnel hiện tại (Windows Firewall default outbound = Block).");
                        ShowNotification("Đã bật Kill Switch: Windows Firewall chuyển default outbound sang Block.", NotificationKind.Success);
                    }
                }
                else
                {
                    _services.Logger.Info("Đã bật Kill Switch trong cài đặt; sẽ áp dụng khi kết nối.");
                    ShowNotification("Kill Switch sẽ được bật khi kết nối.", NotificationKind.Info);
                }
            }
        }
        finally
        {
            _killSwitchBusy = false;
            NotifyStateChanged();
        }
    }

    private async Task<bool> EnableKillSwitchForActiveTunnelAsync()
    {
        if (_wireGuard is null || _activeConnection is null)
        {
            return false;
        }

        // If a previous apply was not fully rolled back, restore the original firewall defaults first.
        // Capturing profiles while our block is still active would otherwise persist "Block" as the backup.
        var previous = _runtimeState;
        if (previous is not null && (previous.KillSwitchApplied || previous.FirewallProfiles.Count > 0))
        {
            var reset = await DisableKillSwitchWithRetryAsync(previous).ConfigureAwait(true);
            if (!reset.Success)
            {
                _services.Logger.Error("Không khôi phục được Windows Firewall trước khi bật lại Kill Switch: " + string.Join("; ", reset.Errors.Take(3)));
                return false;
            }

            previous.KillSwitchApplied = false;
            previous.FirewallProfiles = new List<FirewallProfileBackup>();
            _killSwitchLive = false;
            PersistRuntimeState();
        }

        IReadOnlyList<FirewallProfileBackup> backup;
        try
        {
            backup = await _services.KillSwitch.CaptureProfilesAsync().ConfigureAwait(true);
        }
        catch (KillSwitchOperationException ex)
        {
            _services.Logger.Error(ex.Message);
            return false;
        }

        var state = _runtimeState ?? new RuntimeState();
        state.KillSwitchApplied = true;
        state.FirewallProfiles = backup.ToList();
        state.TunnelAlias = SuzVpnConstants.TunnelName;
        state.ClientAddressCidr = _activeConnection.ClientAddress;
        state.DnsServers = _activeConnection.Dns.ToList();
        state.ProtectedIps = _protectedIps.ToList();
        state.EndpointIps = _endpointIps.ToList();
        _runtimeState = state;
        PersistRuntimeState(); // write-ahead: recovery knows which defaults to restore even if we crash mid-apply

        var request = new FirewallApplyRequest(
            SuzVpnConstants.TunnelName,
            _activeConnection.ClientAddress,
            _wireGuard.WireGuardExe!,
            _endpointIps,
            _protectedIps,
            _activeConnection.Dns);

        var result = await _services.KillSwitch.EnableAsync(request).ConfigureAwait(true);
        if (result.Success)
        {
            _killSwitchLive = true;
            return true;
        }

        var cleaned = await DisableKillSwitchWithRetryAsync(state).ConfigureAwait(true);
        if (cleaned.Success)
        {
            state.KillSwitchApplied = false;
            state.FirewallProfiles = new List<FirewallProfileBackup>();
            if (state.IsEmpty)
            {
                _runtimeState = null;
            }

            PersistRuntimeState();
        }

        _killSwitchLive = false;
        _services.Logger.Error($"Kill Switch không bật được: {result.ErrorMessage}");
        return false;
    }

    private async Task<FirewallDisableResult> DisableKillSwitchWithRetryAsync(RuntimeState state)
    {
        var profiles = state.FirewallProfiles.Count > 0 ? state.FirewallProfiles : null;
        FirewallDisableResult result = new(false, new[] { "Chưa thử." });
        for (var attempt = 0; attempt < 3; attempt++)
        {
            result = await _services.KillSwitch.DisableAsync(profiles).ConfigureAwait(true);
            if (result.Success)
            {
                return result;
            }

            await Task.Delay(250).ConfigureAwait(true);
        }

        return result;
    }

    // ---------- Speed test ----------
    private async Task RunSpeedTestAsync()
    {
        if (_speedTestRunning)
        {
            return;
        }

        _speedTestRunning = true;
        NotifyStateChanged();
        try
        {
            _services.Logger.Info("Đang đo tốc độ thực qua tunnel (4 MB tải xuống, 1 MB tải lên)…");
            var result = await _services.Diagnostics.MeasureSpeedAsync().ConfigureAwait(true);
            if (result is null)
            {
                _services.Logger.Warn("Đo tốc độ thất bại: không kết nối được tới máy chủ đo hoặc tunnel không thông.");
                ShowNotification("Không đo được tốc độ lúc này. Kiểm tra tunnel rồi thử lại.", NotificationKind.Warning);
            }
            else
            {
                _services.Logger.Info(
                    $"Kết quả đo tốc độ: tải xuống {ThroughputFormatter.FormatRate(result.DownloadBytesPerSecond)} ({result.DownloadBytesPerSecond * 8 / 1_000_000:0.0} Mbps) · " +
                    $"tải lên {ThroughputFormatter.FormatRate(result.UploadBytesPerSecond)} ({result.UploadBytesPerSecond * 8 / 1_000_000:0.0} Mbps).");
                ShowNotification("Đã đo tốc độ thực qua tunnel. Xem chi tiết trong nhật ký.", NotificationKind.Success);
            }
        }
        finally
        {
            _speedTestRunning = false;
            NotifyStateChanged();
        }
    }

    // ---------- Helpers ----------
    private void SetPhase(ClientPhase phase)
    {
        _phase = phase;
        if (phase is ClientPhase.Connected)
        {
            _consecutiveUnhealthy = 0;
        }

        NotifyStateChanged();
    }

    private void NotifyStateChanged()
    {
        // Empty property name notifies every binding; state changes are infrequent compared to 1s metric ticks.
        OnPropertyChanged(string.Empty);
        RaiseCommands();
    }

    private void RaiseCommands()
    {
        PrimaryCtaCommand.RaiseCanExecuteChanged();
        ChangeIpCommand.RaiseCanExecuteChanged();
        TerminateSessionCommand.RaiseCanExecuteChanged();
        ToggleKillSwitchCommand.RaiseCanExecuteChanged();
        RunSpeedTestCommand.RaiseCanExecuteChanged();
    }

    private void SaveConfigSafe()
    {
        try
        {
            _services.ConfigStore.Save(_config);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _services.Logger.Error("Không lưu được cấu hình SUZ VPN.", ex);
        }
    }

    private void ShowNotification(string message, NotificationKind kind)
    {
        RunOnUi(() =>
        {
            NotificationMessage = message;
            NotificationKind = kind;
            NotificationVisible = true;
            _notificationTimer.Stop();
            _notificationTimer.Start();
        });
    }

    private void RunOnUi(Action action)
    {
        if (SynchronizationContext.Current == _uiContext)
        {
            action();
        }
        else
        {
            _uiContext.Post(_ => action(), null);
        }
    }

    private void OnLogEntry(object? sender, LogEntry entry)
    {
        RunOnUi(() =>
        {
            ActivityLog.Add(new ActivityLogItem(entry.Timestamp, entry.Level, entry.Message));
            while (ActivityLog.Count > 250)
            {
                ActivityLog.RemoveAt(0);
            }
        });
    }

    private void ClearLog()
    {
        ActivityLog.Clear();
    }

    private void HandleCommandError(string operation, Exception exception)
    {
        _services.Logger.Error($"Lỗi không mong đợi khi {operation}.", exception);
        ShowNotification("Đã xảy ra lỗi không mong đợi. Chi tiết đã được ghi vào nhật ký (không chứa khóa/token).", NotificationKind.Error);
    }

    private static string NonEmptyOr(string? value, string fallback) => string.IsNullOrWhiteSpace(value) ? fallback : value!;

    private static Brush Freeze(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _ticker.Stop();
        _notificationTimer.Stop();
        _services.Logger.EntryWritten -= OnLogEntry;
        _operationLock.Dispose();
    }
}
