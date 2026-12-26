using System.Threading;
using System.Windows;
using System.Windows.Threading;
using SuzVpn.Client.Services;
using SuzVpn.Client.ViewModels;
using SuzVpn.Client.Views;

namespace SuzVpn.Client;

public partial class App : Application
{
    private Mutex? _singleInstanceMutex;
    private ClientServices? _services;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        // One client instance per machine: two instances would fight over the tunnel, routes and firewall.
        _singleInstanceMutex = new Mutex(initiallyOwned: true, @"Global\SuzVpnClientInstance", out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show("SUZ VPN đang chạy trong một cửa sổ khác.", "SUZ VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        try
        {
            _services = ClientServices.CreateDefault();
            _services.Paths.EnsureDirectories();
            var viewModel = new MainViewModel(_services);
            _mainWindow = new MainWindow(viewModel, _services);
            MainWindow = _mainWindow;
            _mainWindow.Show();
        }
        catch (Exception ex)
        {
            // Startup failures must be visible, never silent.
            MessageBox.Show($"Không thể khởi động SUZ VPN: {ex.Message}", "SUZ VPN", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        // Log without leaking secrets and keep the UI alive; the operation that failed reports its own error.
        try
        {
            _services?.Logger.Error("Lỗi giao diện không mong đợi.", e.Exception);
        }
        catch
        {
            // Ignore logging failures.
        }

        MessageBox.Show("Đã xảy ra lỗi không mong đợi. Chi tiết đã được ghi vào nhật ký (không chứa khóa/token).", "SUZ VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _mainWindow?.EmergencyCleanupOnExit();
        }
        catch
        {
            // Best effort; the next launch restores routes and firewall defaults from the backup files.
        }

        _services?.Dispose();
        try
        {
            _singleInstanceMutex?.ReleaseMutex();
        }
        catch
        {
            // Mutex may not be owned if startup failed.
        }

        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }
}
