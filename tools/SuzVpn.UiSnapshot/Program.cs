using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using SuzVpn.Client.Services;
using SuzVpn.Client.ViewModels;
using SuzVpn.Client.Views;

namespace SuzVpn.UiSnapshot;

internal static class Program
{
    private static readonly string[] DefaultScenarios = { "disconnected", "provisioning", "ready", "connected", "rotating", "error" };

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            var outputDirectory = args.Length > 0 ? args[0] : Path.Combine(Environment.CurrentDirectory, "artifacts", "ui-snapshots");
            var scenarios = args.Length > 1 ? args.Skip(1).ToArray() : DefaultScenarios;
            Directory.CreateDirectory(outputDirectory);

            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/SUZ-VPN;component/Themes/SuzVpnTheme.xaml", UriKind.Absolute)
            });

            foreach (var scenario in scenarios)
            {
                if (string.Equals(scenario, "settings", StringComparison.OrdinalIgnoreCase))
                {
                    RenderSettings(app, outputDirectory);
                    continue;
                }

                if (string.Equals(scenario, "confirm", StringComparison.OrdinalIgnoreCase))
                {
                    RenderConfirm(app, outputDirectory);
                    continue;
                }

                RenderMain(app, scenario, outputDirectory);
            }

            Console.WriteLine("Snapshots written to " + outputDirectory);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static void RenderMain(Application app, string scenario, string outputDirectory)
    {
        var services = ClientServices.CreatePreview();
        var viewModel = new MainViewModel(services);
        viewModel.LoadPreviewState(scenario);
        var window = new MainWindow(viewModel, services)
        {
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = 40,
            Top = 40,
            ShowInTaskbar = false
        };
        window.Show();
        window.UpdateLayout();
        DrainDispatcher();
        SaveVisual(window.Content as FrameworkElement ?? window, Path.Combine(outputDirectory, $"main-{scenario}.png"));
        window.Close();
        DrainDispatcher();
    }

    private static void RenderSettings(Application app, string outputDirectory)
    {
        var services = ClientServices.CreatePreview();
        services.Logger.Info("Snapshot tool: preview settings.");
        var window = new SettingsWindow(services)
        {
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = 40,
            Top = 40,
            ShowInTaskbar = false
        };
        window.Show();
        window.UpdateLayout();
        DrainDispatcher();
        SaveVisual(window.Content as FrameworkElement ?? window, Path.Combine(outputDirectory, "settings.png"));
        window.Close();
        DrainDispatcher();
    }

    private static void RenderConfirm(Application app, string outputDirectory)
    {
        var dialog = new ConfirmDialog(new ConfirmOptions(
            "Kết thúc phiên?",
            "Phiên ses_01JQ8Z…Y2B5C sẽ bị thu hồi trên backend và tunnel (nếu đang kết nối) sẽ ngắt ngay. Bạn sẽ cần Khởi tạo vốn lại để tạo phiên mới. Tiếp tục?",
            "Kết thúc phiên",
            "Hủy",
            true,
            "\uE74D"))
        {
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = 40,
            Top = 40,
            ShowInTaskbar = false
        };
        dialog.Show();
        dialog.UpdateLayout();
        DrainDispatcher();
        SaveVisual(dialog.Content as FrameworkElement ?? dialog, Path.Combine(outputDirectory, "confirm.png"));
        dialog.Close();
        DrainDispatcher();
    }

    private static void SaveVisual(FrameworkElement visual, string path)
    {
        visual.UpdateLayout();
        var width = Math.Max(1, (int)Math.Ceiling(visual.ActualWidth));
        var height = Math.Max(1, (int)Math.Ceiling(visual.ActualHeight));
        var bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(path);
        encoder.Save(stream);
        Console.WriteLine($"{Path.GetFileName(path)}: {width}x{height}");
    }

    private static void DrainDispatcher()
    {
        for (var i = 0; i < 4; i++)
        {
            var frame = new DispatcherFrame();
            Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() => frame.Continue = false));
            Dispatcher.PushFrame(frame);
        }
    }
}
