namespace SuzVpn.Backend.Services;

public interface IWireGuardDriver
{
    string Name { get; }
    Task InitializeAsync(CancellationToken cancellationToken);
    string GetServerPublicKey();
    Task SyncPeersAsync(IReadOnlyCollection<SessionRecord> activeSessions, CancellationToken cancellationToken);
    Task AddPeerAsync(SessionRecord session, CancellationToken cancellationToken);
    Task RemovePeerAsync(SessionRecord session, CancellationToken cancellationToken);
    Task<bool> IsHealthyAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Test-only driver. It records peer operations in memory so the HTTP API can be tested on any OS.
/// Production refuses to start with SUZ_WG_DRIVER=memory (see BackendOptions).
/// </summary>
public sealed class InMemoryWireGuardDriver : IWireGuardDriver
{
    private readonly object _sync = new();
    private readonly Dictionary<string, PeerState> _peers = new(StringComparer.Ordinal);
    private readonly string _serverPublicKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    public string Name => "memory";
    public int AddCalls { get; private set; }
    public int RemoveCalls { get; private set; }
    public int SyncCalls { get; private set; }
    public bool FailNextAdd { get; set; }
    public bool FailRemoves { get; set; }

    public IReadOnlyDictionary<string, PeerState> Peers
    {
        get
        {
            lock (_sync)
            {
                return new Dictionary<string, PeerState>(_peers, StringComparer.Ordinal);
            }
        }
    }

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public string GetServerPublicKey() => _serverPublicKey;

    public Task SyncPeersAsync(IReadOnlyCollection<SessionRecord> activeSessions, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            SyncCalls++;
            var activeKeys = activeSessions.Select(s => s.ClientPublicKey).ToHashSet(StringComparer.Ordinal);
            foreach (var key in _peers.Keys.Where(k => !activeKeys.Contains(k)).ToArray())
            {
                _peers.Remove(key);
            }

            foreach (var session in activeSessions)
            {
                _peers[session.ClientPublicKey] = new PeerState(session.ClientAddress, session.ExitIp, session.PresharedKey);
            }
        }

        return Task.CompletedTask;
    }

    public Task AddPeerAsync(SessionRecord session, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            AddCalls++;
            if (FailNextAdd)
            {
                FailNextAdd = false;
                throw new InvalidOperationException("Simulated WireGuard peer failure.");
            }

            if (_peers.ContainsKey(session.ClientPublicKey))
            {
                throw new InvalidOperationException("Peer already exists.");
            }

            _peers[session.ClientPublicKey] = new PeerState(session.ClientAddress, session.ExitIp, session.PresharedKey);
        }

        return Task.CompletedTask;
    }

    public Task RemovePeerAsync(SessionRecord session, CancellationToken cancellationToken)
    {
        lock (_sync)
        {
            RemoveCalls++;
            if (FailRemoves)
            {
                throw new InvalidOperationException("Simulated WireGuard peer removal failure.");
            }

            _peers.Remove(session.ClientPublicKey);
        }

        return Task.CompletedTask;
    }

    public Task<bool> IsHealthyAsync(CancellationToken cancellationToken) => Task.FromResult(true);

    public sealed record PeerState(string ClientAddress, string ExitIp, string PresharedKey);
}
