using System.Text.Json;

namespace SuzVpn.Backend.Services;

public sealed class SessionStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = false };
    private readonly string _statePath;
    private readonly string _dataDir;

    public SessionStore(string dataDir)
    {
        _dataDir = dataDir;
        _statePath = Path.Combine(dataDir, "state.json");
    }

    public string StatePath => _statePath;

    public async Task<List<SessionRecord>> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_statePath))
        {
            return new List<SessionRecord>();
        }

        await using var stream = new FileStream(_statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var records = await JsonSerializer.DeserializeAsync<List<SessionRecord>>(stream, JsonOptions, cancellationToken).ConfigureAwait(false);
        if (records is null)
        {
            throw new InvalidOperationException("State file is empty or invalid.");
        }

        // Basic integrity checks before any record reaches the driver.
        foreach (var record in records)
        {
            if (string.IsNullOrWhiteSpace(record.Id) || string.IsNullOrWhiteSpace(record.RequestId) ||
                !KeyMaterial.IsValidWireGuardKey(record.ClientPublicKey) || !KeyMaterial.IsValidWireGuardKey(record.PresharedKey) ||
                !System.Net.IPAddress.TryParse(record.ClientAddress, out _) || !System.Net.IPAddress.TryParse(record.ExitIp, out _))
            {
                throw new InvalidOperationException("State file contains an invalid session record.");
            }
        }

        return records;
    }

    public async Task SaveAsync(IEnumerable<SessionRecord> records, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(_dataDir);
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(_dataDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        var tempPath = _statePath + ".tmp";
        await using (var stream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true))
        {
            await JsonSerializer.SerializeAsync(stream, records.ToList(), JsonOptions, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        File.Move(tempPath, _statePath, overwrite: true);
    }
}
