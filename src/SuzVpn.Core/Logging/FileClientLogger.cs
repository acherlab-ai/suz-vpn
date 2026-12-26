using System.Globalization;
using System.Text;

namespace SuzVpn.Core.Logging;

/// <summary>Thread-safe, size-bounded file + event logger. Secrets are scrubbed before writing.</summary>
public sealed class FileClientLogger : IClientLogger, IDisposable
{
    private readonly object _sync = new();
    private readonly string? _directory;
    private readonly int _retentionDays;
    private StreamWriter? _writer;
    private DateOnly _writerDate;
    private bool _disposed;

    public event EventHandler<LogEntry>? EntryWritten;

    public FileClientLogger(string? logDirectory, int retentionDays = 14)
    {
        _directory = logDirectory;
        _retentionDays = retentionDays;
        if (!string.IsNullOrWhiteSpace(_directory))
        {
            try
            {
                Directory.CreateDirectory(_directory);
                CleanupOldLogs();
            }
            catch
            {
                // Logging must never prevent the application from starting.
            }
        }
    }

    public string? LogDirectory => _directory;

    public void Debug(string message) => Write(LogLevel.Debug, message);

    public void Info(string message) => Write(LogLevel.Info, message);

    public void Warn(string message) => Write(LogLevel.Warn, message);

    public void Error(string message, Exception? exception = null)
    {
        var text = exception is null ? message : $"{message} | {exception.GetType().Name}: {exception.Message}";
        Write(LogLevel.Error, text);
    }

    private void Write(LogLevel level, string message)
    {
        var entry = new LogEntry(DateTimeOffset.Now, level, SecretRedactor.Scrub(message));
        try
        {
            EntryWritten?.Invoke(this, entry);
        }
        catch
        {
            // A broken UI subscriber must not break logging.
        }

        if (string.IsNullOrWhiteSpace(_directory))
        {
            return;
        }

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                var today = DateOnly.FromDateTime(entry.Timestamp.LocalDateTime);
                if (_writer is null || _writerDate != today)
                {
                    _writer?.Dispose();
                    Directory.CreateDirectory(_directory);
                    var path = Path.Combine(_directory, $"client-{today:yyyyMMdd}.log");
                    _writer = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite), new UTF8Encoding(false));
                    _writerDate = today;
                }

                _writer.WriteLine($"{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{entry.Level.ToString().ToUpperInvariant()}] {entry.Message}");
                _writer.Flush();
            }
            catch
            {
                // Ignore IO failures; the in-memory UI log still receives the event.
            }
        }
    }

    private void CleanupOldLogs()
    {
        if (string.IsNullOrWhiteSpace(_directory) || !Directory.Exists(_directory))
        {
            return;
        }

        var cutoff = DateTime.UtcNow.AddDays(-Math.Max(1, _retentionDays));
        foreach (var file in Directory.EnumerateFiles(_directory, "client-*.log"))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                {
                    File.Delete(file);
                }
            }
            catch
            {
                // Best effort.
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _writer?.Dispose();
            _writer = null;
        }
    }
}

/// <summary>In-memory logger used by tests and UI snapshot tooling.</summary>
public sealed class MemoryClientLogger : IClientLogger
{
    private readonly object _sync = new();
    private readonly List<LogEntry> _entries = new();

    public event EventHandler<LogEntry>? EntryWritten;

    public IReadOnlyList<LogEntry> Entries
    {
        get
        {
            lock (_sync)
            {
                return _entries.ToArray();
            }
        }
    }

    public void Debug(string message) => Add(LogLevel.Debug, message);

    public void Info(string message) => Add(LogLevel.Info, message);

    public void Warn(string message) => Add(LogLevel.Warn, message);

    public void Error(string message, Exception? exception = null)
    {
        var text = exception is null ? message : $"{message} | {exception.GetType().Name}: {exception.Message}";
        Add(LogLevel.Error, text);
    }

    private void Add(LogLevel level, string message)
    {
        var entry = new LogEntry(DateTimeOffset.Now, level, SecretRedactor.Scrub(message));
        lock (_sync)
        {
            _entries.Add(entry);
        }

        EntryWritten?.Invoke(this, entry);
    }

    public string Dump() => string.Join(Environment.NewLine, Entries.Select(e => string.Create(CultureInfo.InvariantCulture, $"{e.Timestamp:HH:mm:ss} [{e.Level}] {e.Message}")));
}
