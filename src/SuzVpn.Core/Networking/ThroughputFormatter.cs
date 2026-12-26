using System.Globalization;

namespace SuzVpn.Core.Networking;

public static class ThroughputFormatter
{
    public static string FormatRate(double bytesPerSecond)
    {
        if (double.IsNaN(bytesPerSecond) || double.IsInfinity(bytesPerSecond) || bytesPerSecond <= 0)
        {
            return "0 B/s";
        }

        if (bytesPerSecond < 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond:0} B/s");
        }

        if (bytesPerSecond < 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / 1024:0.0} KB/s");
        }

        if (bytesPerSecond < 1024d * 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / (1024d * 1024):0.00} MB/s");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / (1024d * 1024 * 1024):0.00} GB/s");
    }

    public static string FormatDuration(TimeSpan remaining)
    {
        if (remaining <= TimeSpan.Zero)
        {
            return "00:00:00";
        }

        var totalHours = (int)remaining.TotalHours;
        return string.Create(CultureInfo.InvariantCulture, $"{totalHours:00}:{remaining.Minutes:00}:{remaining.Seconds:00}");
    }

    public static string FormatLatency(long? milliseconds)
    {
        return milliseconds is null || milliseconds < 0 ? "—" : string.Create(CultureInfo.InvariantCulture, $"{milliseconds.Value} ms");
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
        }

        if (bytes < 1024L * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:0.0} KB");
        }

        if (bytes < 1024L * 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024):0.00} MB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):0.00} GB");
    }
}
