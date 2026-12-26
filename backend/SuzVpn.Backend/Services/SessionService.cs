using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using SuzVpn.Backend.Services;
using SuzVpn.Core;

namespace SuzVpn.Backend.Services;

public sealed class SessionService
{
    private static readonly Regex RequestIdRegex = new("^[A-Za-z0-9_.-]{8,64}$", RegexOptions.Compiled);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, SessionRecord> _sessions = new(StringComparer.Ordinal);
    private readonly BackendOptions _options;
    private readonly IWireGuardDriver _driver;
    private readonly SessionStore _store;
    private readonly ILogger<SessionService> _logger;
    private readonly TimeProvider _time;
    private bool _initialized;
    private string _serverPublicKey = string.Empty;
    private int _exitCursor;
    private uint _nextTunnelOffset = 2;

    public SessionService(BackendOptions options, IWireGuardDriver driver, SessionStore store, ILogger<SessionService> logger, TimeProvider? timeProvider = null)
    {
        _options = options;
        _driver = driver;
        _store = store;
        _logger = logger;
        _time = timeProvider ?? TimeProvider.System;
    }

    public bool IsInitialized => _initialized;

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_initialized)
            {
                return;
            }

            await _driver.InitializeAsync(cancellationToken).ConfigureAwait(false);
            _serverPublicKey = _driver.GetServerPublicKey();
            if (!KeyMaterial.IsValidWireGuardKey(_serverPublicKey))
            {
                throw new InvalidOperationException("WireGuard driver returned an invalid server public key.");
            }

            var loaded = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
            var now = _time.GetUtcNow();
            var changed = false;
            foreach (var record in loaded)
            {
                if (string.IsNullOrWhiteSpace(record.Status))
                {
                    record.Status = "active";
                }

                if (record.Status == "active" && record.ExpiresAt <= now)
                {
                    record.Status = "expired";
                    changed = true;
                }
            }

            _sessions.Clear();
            foreach (var record in loaded)
            {
                _sessions[record.Id] = record;
            }

            var active = _sessions.Values.Where(s => s.Status == "active").ToArray();
            // Reconcile the data plane with persisted state: stale peers are removed and active peers re-applied.
            await _driver.SyncPeersAsync(active, cancellationToken).ConfigureAwait(false);
            foreach (var record in _sessions.Values)
            {
                var installed = record.Status == "active";
                if (record.PeerInstalled != installed)
                {
                    record.PeerInstalled = installed;
                    changed = true;
                }
            }

            if (changed || !File.Exists(_store.StatePath))
            {
                await _store.SaveAsync(_sessions.Values, cancellationToken).ConfigureAwait(false);
            }

            _initialized = true;
            _logger.LogInformation("Session service initialized: active={Active}, total={Total}, exitIps={ExitIps}, maxActive={MaxActive}",
                active.Length, _sessions.Count, _options.ExitIps.Count, _options.MaxActiveSessions);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SessionEnvelopeDto> CreateSessionAsync(CreateSessionRequestDto request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var now = _time.GetUtcNow();
            await ExpireDueLockedAsync(now, cancellationToken).ConfigureAwait(false);

            var requestId = string.IsNullOrWhiteSpace(request.RequestId) ? "req_" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() : request.RequestId.Trim();
            if (!RequestIdRegex.IsMatch(requestId))
            {
                throw new ApiException(400, "invalid_request", "request_id must match [A-Za-z0-9_.-]{8,64}.");
            }

            if (!KeyMaterial.IsValidWireGuardKey(request.ClientPublicKey))
            {
                throw new ApiException(400, "invalid_request", "client_public_key must be a canonical base64-encoded 32-byte WireGuard key.");
            }

            var clientPublicKey = request.ClientPublicKey!;
            var label = NormalizeLabel(request.Label);

            if (_sessions.Values.FirstOrDefault(s => string.Equals(s.RequestId, requestId, StringComparison.Ordinal)) is { } existing)
            {
                if (string.Equals(existing.ClientPublicKey, clientPublicKey, StringComparison.Ordinal) && existing.Status == "active" && existing.ExpiresAt > now)
                {
                    _logger.LogInformation("Idempotent session create: session={SessionId} status={Status}", existing.Id, existing.Status);
                    return BuildEnvelope(existing, now);
                }

                throw new ApiException(409, "request_conflict", "request_id already belongs to a different or inactive session.");
            }

            if (_sessions.Values.Any(s => s.Status == "active" && s.ExpiresAt > now && string.Equals(s.ClientPublicKey, clientPublicKey, StringComparison.Ordinal)))
            {
                throw new ApiException(409, "request_conflict", "client_public_key already has an active session.");
            }

            var activeCount = _sessions.Values.Count(s => s.Status == "active" && s.ExpiresAt > now);
            if (activeCount >= _options.MaxActiveSessions)
            {
                throw new ApiException(409, "max_sessions", "Maximum active sessions reached.");
            }

            string? excludeExitIp = null;
            if (!string.IsNullOrWhiteSpace(request.ExcludeExitIp))
            {
                if (!IPAddress.TryParse(request.ExcludeExitIp.Trim(), out var excluded) || excluded.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    throw new ApiException(400, "invalid_request", "exclude_exit_ip must be a valid IPv4 address.");
                }

                excludeExitIp = excluded.ToString();
            }

            var exitIp = SelectExitIpLocked(excludeExitIp);
            var clientAddress = AllocateTunnelIpLocked();
            var ttl = request.TtlSeconds is null
                ? _options.MaxTtlSeconds
                : Math.Clamp(request.TtlSeconds.Value, BackendOptions.MinTtlSeconds, Math.Min(_options.MaxTtlSeconds, BackendOptions.HardMaxTtlSeconds));

            if (request.TtlSeconds is <= 0)
            {
                throw new ApiException(400, "invalid_request", "ttl_seconds must be positive.");
            }

            string sessionId;
            do
            {
                sessionId = KeyMaterial.NewSessionId(now);
            }
            while (_sessions.ContainsKey(sessionId));

            var record = new SessionRecord
            {
                Id = sessionId,
                RequestId = requestId,
                Status = "active",
                CreatedAt = now,
                ExpiresAt = now.AddSeconds(ttl),
                TtlSeconds = ttl,
                Label = label,
                ClientPublicKey = clientPublicKey,
                ClientAddress = clientAddress,
                ExitIp = exitIp,
                PresharedKey = KeyMaterial.GeneratePresharedKeyBase64(),
                PeerInstalled = false
            };

            try
            {
                await _driver.AddPeerAsync(record, cancellationToken).ConfigureAwait(false);
                record.PeerInstalled = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError("WireGuard driver failed to add peer for session={SessionId}: {ErrorType}", record.Id, ex.GetType().Name);
                throw new ApiException(502, "driver_error", "WireGuard driver could not add the peer.");
            }

            _sessions[record.Id] = record;
            try
            {
                await _store.SaveAsync(_sessions.Values, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _sessions.Remove(record.Id);
                try
                {
                    await _driver.RemovePeerAsync(record, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception cleanupEx)
                {
                    _logger.LogError("Failed to roll back peer after state save failure: session={SessionId}, error={ErrorType}", record.Id, cleanupEx.GetType().Name);
                }

                _logger.LogError("Failed to persist session={SessionId}: {ErrorType}", record.Id, ex.GetType().Name);
                throw new ApiException(500, "storage_error", "Session state could not be persisted.");
            }

            _logger.LogInformation("Session created: session={SessionId}, request={RequestId}, ttlSeconds={Ttl}, active={Active}",
                record.Id, record.RequestId, record.TtlSeconds, activeCount + 1);
            return BuildEnvelope(record, now);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SessionEnvelopeDto> GetSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var now = _time.GetUtcNow();
            await ExpireDueLockedAsync(now, cancellationToken).ConfigureAwait(false);
            if (!_sessions.TryGetValue(sessionId, out var record))
            {
                throw new ApiException(404, "not_found", "Session not found.");
            }

            return BuildEnvelope(record, now);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SessionEnvelopeDto> GetByRequestAsync(string requestId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var now = _time.GetUtcNow();
            await ExpireDueLockedAsync(now, cancellationToken).ConfigureAwait(false);
            var record = _sessions.Values.FirstOrDefault(s => string.Equals(s.RequestId, requestId, StringComparison.Ordinal));
            if (record is null)
            {
                throw new ApiException(404, "not_found", "Session not found.");
            }

            return BuildEnvelope(record, now);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<SessionSummaryDto>> ListSessionsAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            await ExpireDueLockedAsync(_time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
            return _sessions.Values.OrderByDescending(s => s.CreatedAt).Select(ToSummary).ToArray();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SessionSummaryDto> RevokeSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var now = _time.GetUtcNow();
            await ExpireDueLockedAsync(now, cancellationToken).ConfigureAwait(false);
            if (!_sessions.TryGetValue(sessionId, out var record))
            {
                throw new ApiException(404, "not_found", "Session not found.");
            }

            if (record.Status != "active")
            {
                return ToSummary(record);
            }

            try
            {
                if (record.PeerInstalled)
                {
                    await _driver.RemovePeerAsync(record, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError("WireGuard driver failed to revoke session={SessionId}: {ErrorType}", record.Id, ex.GetType().Name);
                throw new ApiException(502, "driver_error", "WireGuard driver could not remove the peer.");
            }

            record.PeerInstalled = false;
            record.Status = "revoked";
            await _store.SaveAsync(_sessions.Values, cancellationToken).ConfigureAwait(false);
            _logger.LogInformation("Session revoked: session={SessionId}", record.Id);
            return ToSummary(record);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<BackendStatusDto> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var now = _time.GetUtcNow();
            await ExpireDueLockedAsync(now, cancellationToken).ConfigureAwait(false);
            return new BackendStatusDto
            {
                Status = "ok",
                Version = SuzVpnConstants.Version,
                ActiveSessions = _sessions.Values.Count(s => s.Status == "active" && s.ExpiresAt > now),
                MaxSessions = _options.MaxActiveSessions,
                ExitIpCount = _options.ExitIps.Count,
                ServerTime = now
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Called by the background sweeper. Expires sessions at or past expires_at and removes their peers.</summary>
    public async Task<int> ExpireDueSessionsAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            var expired = await ExpireDueLockedAsync(_time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
            await CleanupPendingPeerRemovalsLockedAsync(cancellationToken).ConfigureAwait(false);
            return expired;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<int> ExpireDueLockedAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var changed = false;
        var expired = 0;
        foreach (var record in _sessions.Values.Where(s => s.Status == "active" && s.ExpiresAt <= now).ToArray())
        {
            record.Status = "expired";
            expired++;
            changed = true;
            if (record.PeerInstalled)
            {
                try
                {
                    await _driver.RemovePeerAsync(record, cancellationToken).ConfigureAwait(false);
                    record.PeerInstalled = false;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // The session is expired logically no matter what. Peer removal will be retried by the sweeper.
                    _logger.LogError("Failed to remove expired peer: session={SessionId}, error={ErrorType}", record.Id, ex.GetType().Name);
                }
            }

            _logger.LogInformation("Session expired: session={SessionId}, request={RequestId}", record.Id, record.RequestId);
        }

        if (changed)
        {
            await _store.SaveAsync(_sessions.Values, cancellationToken).ConfigureAwait(false);
        }

        return expired;
    }

    private async Task CleanupPendingPeerRemovalsLockedAsync(CancellationToken cancellationToken)
    {
        var changed = false;
        foreach (var record in _sessions.Values.Where(s => s.Status != "active" && s.PeerInstalled).ToArray())
        {
            try
            {
                await _driver.RemovePeerAsync(record, cancellationToken).ConfigureAwait(false);
                record.PeerInstalled = false;
                changed = true;
                _logger.LogInformation("Retried peer removal for inactive session={SessionId}: success", record.Id);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning("Retry of peer removal failed for session={SessionId}: {ErrorType}", record.Id, ex.GetType().Name);
            }
        }

        if (changed)
        {
            await _store.SaveAsync(_sessions.Values, cancellationToken).ConfigureAwait(false);
        }
    }

    private string SelectExitIpLocked(string? excludeExitIp)
    {
        var active = _sessions.Values.Where(s => s.Status == "active").ToArray();
        var count = _options.ExitIps.Count;
        var candidates = new List<(string Ip, int Index, int Active, int Distance)>();
        for (var i = 0; i < count; i++)
        {
            var ip = _options.ExitIps[i];
            if (excludeExitIp is not null && string.Equals(ip, excludeExitIp, StringComparison.Ordinal))
            {
                continue;
            }

            var activeForIp = active.Count(s => string.Equals(s.ExitIp, ip, StringComparison.Ordinal));
            var distance = (i - _exitCursor + count) % count;
            candidates.Add((ip, i, activeForIp, distance));
        }

        if (candidates.Count == 0)
        {
            throw new ApiException(409, "no_alternate_exit", "No alternate exit IP is available.");
        }

        var chosen = candidates.OrderBy(c => c.Active).ThenBy(c => c.Distance).First();
        _exitCursor = (chosen.Index + 1) % count;
        return chosen.Ip;
    }

    private string AllocateTunnelIpLocked()
    {
        var used = _sessions.Values
            .Where(s => s.Status == "active")
            .Select(s => s.ClientAddress)
            .ToHashSet(StringComparer.Ordinal);
        var first = _options.TunnelFirstClientIp;
        var last = _options.TunnelLastClientIp;
        if (last < first)
        {
            throw new ApiException(409, "max_sessions", "Tunnel address pool is exhausted.");
        }

        var capacity = last - first + 1;
        var startOffset = Math.Clamp(_nextTunnelOffset, first, last);
        for (uint step = 0; step < capacity; step++)
        {
            var candidate = first + ((startOffset - first + step) % capacity);
            var text = UIntToIp(candidate).ToString();
            if (!used.Contains(text))
            {
                _nextTunnelOffset = candidate >= last ? first : candidate + 1;
                return text;
            }
        }

        throw new ApiException(409, "max_sessions", "Tunnel address pool is exhausted.");
    }

    private SessionEnvelopeDto BuildEnvelope(SessionRecord record, DateTimeOffset now)
    {
        var envelope = new SessionEnvelopeDto
        {
            Session = ToSummary(record),
            ServerTime = now,
            Connection = null
        };

        if (record.Status == "active" && record.ExpiresAt > now)
        {
            envelope.Connection = new WireGuardConnectionDto
            {
                Protocol = "wireguard",
                Endpoint = _options.Endpoint,
                ServerPublicKey = _serverPublicKey,
                ClientAddress = record.ClientAddress + "/32",
                AllowedIps = new List<string> { "0.0.0.0/1", "128.0.0.0/1" },
                Dns = _options.Dns.ToList(),
                PresharedKey = record.PresharedKey,
                Mtu = 1420,
                PersistentKeepalive = 25
            };
        }

        return envelope;
    }

    private static SessionSummaryDto ToSummary(SessionRecord record) => new()
    {
        Id = record.Id,
        RequestId = record.RequestId,
        Status = record.Status,
        CreatedAt = record.CreatedAt,
        ExpiresAt = record.ExpiresAt,
        TtlSeconds = record.TtlSeconds,
        Label = record.Label,
        ExitIp = record.ExitIp,
        ClientPublicKey = record.ClientPublicKey
    };

    private static string? NormalizeLabel(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return null;
        }

        var trimmed = label.Trim();
        if (trimmed.Length > 64 || trimmed.Any(char.IsControl))
        {
            throw new ApiException(400, "invalid_request", "label must be at most 64 printable characters.");
        }

        return trimmed;
    }

    private static IPAddress UIntToIp(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        bytes[0] = (byte)(value >> 24);
        bytes[1] = (byte)(value >> 16);
        bytes[2] = (byte)(value >> 8);
        bytes[3] = (byte)value;
        return new IPAddress(bytes);
    }

    private void EnsureInitialized()
    {
        if (!_initialized)
        {
            throw new InvalidOperationException("SessionService is not initialized.");
        }
    }
}
