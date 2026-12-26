namespace SuzVpn.Client.Services;

public sealed record ConfirmOptions(
    string Title,
    string Message,
    string ConfirmText,
    string CancelText = "Hủy",
    bool Danger = false,
    string Glyph = "\uE7BA");

public interface IDialogService
{
    Task<bool> ConfirmAsync(ConfirmOptions options);
}

/// <summary>Used by design-time previews and tests; never confirms destructive actions.</summary>
public sealed class NullDialogService : IDialogService
{
    public Task<bool> ConfirmAsync(ConfirmOptions options) => Task.FromResult(false);
}
