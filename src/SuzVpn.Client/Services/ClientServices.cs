using SuzVpn.Core.Config;
using SuzVpn.Core.Logging;
using SuzVpn.Core.Security;
using SuzVpn.Client.Views;

namespace SuzVpn.Client.Services;

/// <summary>Composition root for client-side services. No service holds credentials except ICredentialStore.</summary>
public sealed class ClientServices : IDisposable
{
    public ClientServices(
        AppPaths paths,
        ConfigStore configStore,
        ICredentialStore credentials,
        IWireGuardService wireGuard,
        IRoutingManager routing,
        IKillSwitchManager killSwitch,
        Func<string, IPublicIpService> publicIpFactory,
        IDiagnosticsService diagnostics,
        IClientLogger logger,
        RuntimeStateStore runtimeState,
        IDialogService dialogs)
    {
        Paths = paths;
        ConfigStore = configStore;
        Credentials = credentials;
        WireGuard = wireGuard;
        Routing = routing;
        KillSwitch = killSwitch;
        PublicIpFactory = publicIpFactory;
        Diagnostics = diagnostics;
        Logger = logger;
        RuntimeState = runtimeState;
        Dialogs = dialogs;
    }

    public AppPaths Paths { get; }
    public ConfigStore ConfigStore { get; }
    public ICredentialStore Credentials { get; }
    public IWireGuardService WireGuard { get; }
    public IRoutingManager Routing { get; }
    public IKillSwitchManager KillSwitch { get; }
    public Func<string, IPublicIpService> PublicIpFactory { get; }
    public IDiagnosticsService Diagnostics { get; }
    public IClientLogger Logger { get; }
    public RuntimeStateStore RuntimeState { get; }
    public IDialogService Dialogs { get; }

    public static ClientServices CreateDefault()
    {
        var paths = AppPaths.CreateDefault();
        var logger = new FileClientLogger(paths.LogsDirectory);
        return new ClientServices(
            paths,
            new ConfigStore(paths.BaseDirectory),
            new WindowsCredentialStore(),
            new WireGuardWindowsService(paths, logger),
            new WindowsRoutingManager(logger),
            new WindowsKillSwitchManager(logger),
            url => new PublicIpService(url),
            new DiagnosticsService(),
            logger,
            new RuntimeStateStore(paths.BackupDirectory, logger),
            new WpfDialogService(() => System.Windows.Application.Current?.MainWindow));
    }

    /// <summary>Services for rendering the UI snapshot without touching the real network, firewall, tunnel or credentials.</summary>
    public static ClientServices CreatePreview()
    {
        var paths = new AppPaths(Path.Combine(Path.GetTempPath(), "suz-vpn-preview"));
        var logger = new MemoryClientLogger();
        return new ClientServices(
            paths,
            new ConfigStore(paths.BaseDirectory),
            new InMemoryCredentialStore(),
            new WireGuardWindowsService(paths, logger),
            new WindowsRoutingManager(logger),
            new WindowsKillSwitchManager(logger),
            url => new PublicIpService(url),
            new DiagnosticsService(),
            logger,
            new RuntimeStateStore(paths.BackupDirectory, logger),
            new NullDialogService());
    }

    public void Dispose()
    {
        (Logger as IDisposable)?.Dispose();
    }
}
