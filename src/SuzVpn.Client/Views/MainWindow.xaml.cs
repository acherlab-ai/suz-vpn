using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using SuzVpn.Client.Services;
using SuzVpn.Client.ViewModels;

namespace SuzVpn.Client.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private readonly ClientServices _services;
    private bool _allowClose;
    private bool _closingInProgress;
    private bool _initialized;

    public MainWindow(MainViewModel viewModel, ClientServices services)
    {
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        _services = services ?? throw new ArgumentNullException(nameof(services));
        InitializeComponent();
        DataContext = _viewModel;
        Loaded += OnLoaded;
        Closing += OnClosing;
        Closed += OnClosed;
        StateChanged += OnWindowStateChanged;
        _viewModel.ActivityLog.CollectionChanged += OnActivityLogChanged;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        try
        {
            await _viewModel.InitializeAsync();
            ScrollLogToEnd();
        }
        catch (Exception ex)
        {
            _services.Logger.Error("Không khởi tạo được ứng dụng.", ex);
            _viewModel.ShowError("Không khởi tạo được ứng dụng. Chi tiết đã được ghi vào nhật ký.");
        }
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_allowClose)
        {
            return;
        }

        // Always intercept the first close request so the tunnel, firewall and routes are cleaned up first.
        e.Cancel = true;
        if (_closingInProgress)
        {
            return;
        }

        _closingInProgress = true;
        try
        {
            var canClose = await _viewModel.ShutdownFromWindowAsync();
            if (canClose)
            {
                _allowClose = true;
                Close();
            }
        }
        catch (Exception ex)
        {
            _services.Logger.Error("Không thể đóng ứng dụng an toàn.", ex);
            _viewModel.ShowError("Không thể đóng ứng dụng an toàn. Hãy thử lại.");
        }
        finally
        {
            _closingInProgress = false;
        }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        _viewModel.ActivityLog.CollectionChanged -= OnActivityLogChanged;
        _viewModel.Dispose();
    }

    /// <summary>Last-chance, best-effort cleanup called from App.OnExit. Normal closes already cleaned up.</summary>
    public void EmergencyCleanupOnExit()
    {
        if (_viewModel.HasUncleanState)
        {
            _viewModel.EmergencyCleanupOnExit();
        }
    }

    private void OnActivityLogChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Add)
        {
            return;
        }

        ScrollLogToEnd();
    }

    private void ScrollLogToEnd()
    {
        // Defer until layout has created the container for the newest item.
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            try
            {
                if (LogList.Items.Count > 0)
                {
                    LogList.ScrollIntoView(LogList.Items[LogList.Items.Count - 1]);
                }
            }
            catch
            {
                // Scrolling is cosmetic.
            }
        }));
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            ToggleMaximize();
            return;
        }

        if (e.ButtonState == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void Minimize_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void Maximize_Click(object sender, RoutedEventArgs e)
    {
        ToggleMaximize();
    }

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        var maximized = WindowState == WindowState.Maximized;
        MaximizeButton.Content = maximized ? "\uE923" : "\uE922";
        WindowFrame.BorderThickness = maximized ? new Thickness(0) : new Thickness(1);
        WindowFrame.Margin = maximized ? new Thickness(7) : new Thickness(0);
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.SettingsEnabled)
        {
            return;
        }

        var dialog = new SettingsWindow(_services)
        {
            Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        if (dialog.ShowDialog() == true)
        {
            _viewModel.ReloadConfigFromStore();
            if (dialog.SavedMessage is not null)
            {
                _viewModel.ShowInfo(dialog.SavedMessage);
            }
        }
    }
}
