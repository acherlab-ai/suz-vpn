using SuzVpn.Backend.Services;

namespace SuzVpn.Backend.Services;

public sealed class SessionBootstrapService : IHostedService
{
    private readonly SessionService _sessions;
    private readonly ILogger<SessionBootstrapService> _logger;

    public SessionBootstrapService(SessionService sessions, ILogger<SessionBootstrapService> logger)
    {
        _sessions = sessions;
        _logger = logger;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _sessions.InitializeAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogCritical("SUZ VPN backend failed to initialize: {ErrorType}: {Message}", ex.GetType().Name, ex.Message);
            throw;
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

public sealed class SessionSweeperService : BackgroundService
{
    private readonly SessionService _sessions;
    private readonly BackendOptions _options;
    private readonly ILogger<SessionSweeperService> _logger;

    public SessionSweeperService(SessionService sessions, BackendOptions options, ILogger<SessionSweeperService> logger)
    {
        _sessions = sessions;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_options.SweepIntervalSeconds));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    var expired = await _sessions.ExpireDueSessionsAsync(stoppingToken).ConfigureAwait(false);
                    if (expired > 0)
                    {
                        _logger.LogInformation("Sweeper expired {Count} session(s).", expired);
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // Keep sweeping even if one tick fails; never log secrets.
                    _logger.LogError("Session sweep failed: {ErrorType}: {Message}", ex.GetType().Name, ex.Message);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }
}
