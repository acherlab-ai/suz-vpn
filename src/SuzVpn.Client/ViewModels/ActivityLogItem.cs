using SuzVpn.Core.Logging;

namespace SuzVpn.Client.ViewModels;

public sealed class ActivityLogItem
{
    public ActivityLogItem(DateTimeOffset timestamp, LogLevel level, string message)
    {
        Timestamp = timestamp;
        Level = level;
        Message = message;
    }

    public DateTimeOffset Timestamp { get; }
    public LogLevel Level { get; }
    public string Message { get; }
    public string TimeText => Timestamp.ToLocalTime().ToString("HH:mm:ss");
    public string LevelText => Level switch
    {
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO",
        LogLevel.Warn => "WARN",
        LogLevel.Error => "ERROR",
        _ => "INFO"
    };
}

public enum NotificationKind
{
    Info,
    Success,
    Warning,
    Error
}
