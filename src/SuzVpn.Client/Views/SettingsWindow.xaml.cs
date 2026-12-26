using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using SuzVpn.Client.Services;
using SuzVpn.Core;
using SuzVpn.Core.Models;
using SuzVpn.Core.Security;

namespace SuzVpn.Client.Views;

public partial class SettingsWindow : Window
{
    private readonly ClientServices _services;
    private AppConfig _config;

    public SettingsWindow(ClientServices services)
    {
        _services = services ?? throw new ArgumentNullException(nameof(services));
        _config = _services.ConfigStore.Load();
        InitializeComponent();
        LoadFields();
        UpdateModeVisibility();
        UpdateTokenStatuses();
    }

    public string? SavedMessage { get; private set; }

    private void LoadFields()
    {
        var config = _config.Clone().Normalize();
        BackendUrlBox.Text = config.BackendUrl;
        GitHubRepoUrlBox.Text = config.GitHubRepoUrl;
        TtlBox.Text = config.SessionTtlSeconds.ToString(CultureInfo.InvariantCulture);
        GitHubTimeoutBox.Text = config.GitHubTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
        IpCheckBox.Text = config.IpCheckUrl;
        PingTargetBox.Text = config.PingTarget;
        WireGuardDirBox.Text = config.WireGuardDirectory;
        ExtraProtectedBox.Text = config.ExtraProtectedIps;
        SessionLabelBox.Text = config.SessionLabel;
        if (config.IsGitHubMode)
        {
            GitHubModeRadio.IsChecked = true;
        }
        else
        {
            DirectModeRadio.IsChecked = true;
        }
    }

    private void Mode_Checked(object sender, RoutedEventArgs e)
    {
        if (GitHubPanel is null || BackendPanel is null)
        {
            return;
        }

        UpdateModeVisibility();
    }

    private void UpdateModeVisibility()
    {
        if (GitHubPanel is null || BackendPanel is null)
        {
            return;
        }

        var github = GitHubModeRadio.IsChecked == true;
        GitHubPanel.Visibility = github ? Visibility.Visible : Visibility.Collapsed;
        BackendPanel.Visibility = github ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateTokenStatuses()
    {
        SetTokenStatus(ApiTokenStatus, _services.Credentials, SuzVpnConstants.ApiTokenCredentialKey);
        SetTokenStatus(GitHubTokenStatus, _services.Credentials, SuzVpnConstants.GitHubTokenCredentialKey);
    }

    private void SetTokenStatus(System.Windows.Controls.TextBlock target, ICredentialStore store, string key)
    {
        bool hasToken;
        try
        {
            hasToken = store.HasSecret(key);
        }
        catch (CredentialStoreException)
        {
            target.Text = "Lỗi Credential Manager";
            target.Foreground = (Brush)FindResource("Brush.Danger");
            return;
        }

        target.Text = hasToken ? "Đã lưu trong Credential Manager" : "Chưa lưu token";
        target.Foreground = (Brush)FindResource(hasToken ? "Brush.Success" : "Brush.Danger");
    }

    private void DeleteApiToken_Click(object sender, RoutedEventArgs e)
    {
        DeleteToken(SuzVpnConstants.ApiTokenCredentialKey, "API token", ApiTokenBox, ApiTokenStatus);
    }

    private void DeleteGitHubToken_Click(object sender, RoutedEventArgs e)
    {
        DeleteToken(SuzVpnConstants.GitHubTokenCredentialKey, "GitHub token", GitHubTokenBox, GitHubTokenStatus);
    }

    private void DeleteToken(string key, string label, System.Windows.Controls.PasswordBox input, System.Windows.Controls.TextBlock status)
    {
        try
        {
            _services.Credentials.DeleteSecret(key);
            input.Clear();
            SetTokenStatus(status, _services.Credentials, key);
            _services.Logger.Info($"Đã xóa {label} khỏi Windows Credential Manager.");
            ShowError(string.Empty);
        }
        catch (CredentialStoreException ex)
        {
            _services.Logger.Error($"Không xóa được {label} khỏi Windows Credential Manager.");
            ShowError($"Không xóa được {label}: {ex.Message}");
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var errors = new List<string>();
        var config = new AppConfig
        {
            BackendUrl = BackendUrlBox.Text,
            ApiMode = GitHubModeRadio.IsChecked == true ? ApiModes.GitHub : ApiModes.Direct,
            GitHubRepoUrl = GitHubRepoUrlBox.Text,
            KillSwitchEnabled = _config.KillSwitchEnabled,
            ExtraProtectedIps = ExtraProtectedBox.Text,
            SessionTtlSeconds = _config.SessionTtlSeconds,
            GitHubTimeoutSeconds = _config.GitHubTimeoutSeconds,
            IpCheckUrl = IpCheckBox.Text,
            PingTarget = PingTargetBox.Text,
            WireGuardDirectory = WireGuardDirBox.Text,
            SessionLabel = SessionLabelBox.Text
        };

        if (!int.TryParse(TtlBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var ttl) ||
            ttl < 60 || ttl > SuzVpnConstants.MaxSessionTtlSeconds)
        {
            errors.Add($"Thời hạn phiên phải là số nguyên từ 60 đến {SuzVpnConstants.MaxSessionTtlSeconds} giây (tối đa 6 giờ).");
        }
        else
        {
            config.SessionTtlSeconds = ttl;
        }

        if (!int.TryParse(GitHubTimeoutBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var timeout) ||
            timeout < 30 || timeout > 600)
        {
            errors.Add("Thời gian chờ GitHub Actions phải là số nguyên từ 30 đến 600 giây.");
        }
        else
        {
            config.GitHubTimeoutSeconds = timeout;
        }

        if (!PublicIpService.IsValidIpCheckUrl(config.IpCheckUrl))
        {
            errors.Add("IP check URL phải là HTTPS (HTTP chỉ chấp nhận localhost).");
        }

        var ping = (config.PingTarget ?? string.Empty).Trim();
        if (ping.Length is 0 or > 253 || ping.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-' or ':')))
        {
            errors.Add("Ping target không hợp lệ (chỉ nhận IP hoặc hostname).");
        }

        foreach (var part in (config.ExtraProtectedIps ?? string.Empty).Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!IPAddress.TryParse(part.Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            {
                errors.Add($"IP bảo vệ bổ sung không phải IPv4 hợp lệ: {part.Trim()}");
                break;
            }
        }

        if ((config.SessionLabel ?? string.Empty).Trim().Length > 64)
        {
            errors.Add("Nhãn phiên tối đa 64 ký tự.");
        }

        config.Normalize();

        var apiTokenInput = ApiTokenBox.Password.Trim();
        var githubTokenInput = GitHubTokenBox.Password.Trim();
        bool hasApiToken;
        bool hasGitHubToken;
        try
        {
            hasApiToken = apiTokenInput.Length > 0 || _services.Credentials.HasSecret(SuzVpnConstants.ApiTokenCredentialKey);
            hasGitHubToken = githubTokenInput.Length > 0 || _services.Credentials.HasSecret(SuzVpnConstants.GitHubTokenCredentialKey);
        }
        catch (CredentialStoreException ex)
        {
            ShowError("Không đọc được Windows Credential Manager: " + ex.Message);
            return;
        }

        errors.AddRange(config.ValidateForProvisioning(hasApiToken, hasGitHubToken));
        if (errors.Count > 0)
        {
            ShowError("Chưa thể lưu cài đặt:\n• " + string.Join("\n• ", errors.Distinct(StringComparer.Ordinal)));
            return;
        }

        try
        {
            // Tokens go only to Windows Credential Manager; blank password boxes keep the existing token.
            // Only the active mode's token box can have been edited, so a hidden box cannot rewrite the other token.
            if (!config.IsGitHubMode && apiTokenInput.Length > 0)
            {
                _services.Credentials.SetSecret(SuzVpnConstants.ApiTokenCredentialKey, apiTokenInput);
                ApiTokenBox.Clear();
            }

            if (config.IsGitHubMode && githubTokenInput.Length > 0)
            {
                _services.Credentials.SetSecret(SuzVpnConstants.GitHubTokenCredentialKey, githubTokenInput);
                GitHubTokenBox.Clear();
            }

            _services.ConfigStore.Save(config);
        }
        catch (CredentialStoreException ex)
        {
            _services.Logger.Error("Không lưu được token vào Windows Credential Manager.");
            ShowError("Không lưu được token vào Windows Credential Manager: " + ex.Message);
            return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _services.Logger.Error("Không lưu được tệp cấu hình SUZ VPN.", ex);
            ShowError("Không ghi được client.json. Hãy kiểm tra quyền ghi vào thư mục SUZ VPN.");
            return;
        }

        _config = config;
        var target = config.IsGitHubMode ? config.GitHubRepoUrl : config.BackendUrl;
        _services.Logger.Info($"Đã lưu cài đặt: chế độ {config.ApiMode}, đích {target}, TTL {config.SessionTtlSeconds}s. Token không được ghi log.");
        SavedMessage = "Đã lưu cài đặt. Cấu hình mới áp dụng cho lần tạo phiên tiếp theo.";
        DialogResult = true;
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = string.IsNullOrWhiteSpace(message) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }
}
