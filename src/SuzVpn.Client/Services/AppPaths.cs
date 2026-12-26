namespace SuzVpn.Client.Services;

public sealed class AppPaths
{
    public AppPaths(string baseDirectory)
    {
        BaseDirectory = baseDirectory;
        TunnelDirectory = Path.Combine(baseDirectory, "tunnel");
        LogsDirectory = Path.Combine(baseDirectory, "logs");
        BackupDirectory = Path.Combine(baseDirectory, "backup");
    }

    public string BaseDirectory { get; }
    public string TunnelDirectory { get; }
    public string LogsDirectory { get; }
    public string BackupDirectory { get; }
    public string TunnelConfigPath => Path.Combine(TunnelDirectory, SuzVpnConstants.TunnelName + ".conf");
    public string TunnelServiceName => $"WireGuardTunnel${SuzVpnConstants.TunnelName}";

    public static AppPaths CreateDefault()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return new AppPaths(Path.Combine(programData, "SUZ VPN"));
    }

    public void EnsureDirectories()
    {
        Directory.CreateDirectory(BaseDirectory);
        Directory.CreateDirectory(TunnelDirectory);
        Directory.CreateDirectory(LogsDirectory);
        Directory.CreateDirectory(BackupDirectory);
    }
}

public sealed record OperationResult(bool Success, string? ErrorMessage = null)
{
    public static OperationResult Ok => new(true);
    public static OperationResult Fail(string message) => new(false, message);
}
