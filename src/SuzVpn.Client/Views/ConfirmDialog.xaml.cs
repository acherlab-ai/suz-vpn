using System.Windows;
using System.Windows.Input;
using SuzVpn.Client.Services;

namespace SuzVpn.Client.Views;

public partial class ConfirmDialog : Window
{
    private readonly ConfirmOptions _options;

    public ConfirmDialog(ConfirmOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        InitializeComponent();
        TitleText.Text = options.Title;
        MessageText.Text = options.Message;
        ConfirmButton.Content = options.ConfirmText;
        CancelButton.Content = options.CancelText;
        DialogGlyph.Text = string.IsNullOrWhiteSpace(options.Glyph) ? "\uE7BA" : options.Glyph;

        if (options.Danger)
        {
            ConfirmButton.Style = (Style)FindResource("DangerButton");
            IconTile.Background = (System.Windows.Media.Brush)FindResource("Brush.DangerSoft");
            DialogGlyph.Foreground = (System.Windows.Media.Brush)FindResource("Brush.Danger");
        }
        else
        {
            IconTile.Background = (System.Windows.Media.Brush)FindResource("Brush.CyanSoft");
            DialogGlyph.Foreground = (System.Windows.Media.Brush)FindResource("Brush.Cyan");
        }
    }

    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
