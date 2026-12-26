using System.Windows;

namespace SuzVpn.Client.Services;

/// <summary>Shows the in-app confirmation dialog on behalf of view-model code.</summary>
public sealed class WpfDialogService : IDialogService
{
    private readonly Func<Window?> _ownerProvider;

    public WpfDialogService(Func<Window?> ownerProvider)
    {
        _ownerProvider = ownerProvider ?? throw new ArgumentNullException(nameof(ownerProvider));
    }

    public Task<bool> ConfirmAsync(ConfirmOptions options)
    {
        var owner = _ownerProvider();
        if (owner is null || !owner.IsLoaded)
        {
            return Task.FromResult(false);
        }

        var dialog = new Views.ConfirmDialog(options)
        {
            Owner = owner,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        return Task.FromResult(dialog.ShowDialog() == true);
    }
}
