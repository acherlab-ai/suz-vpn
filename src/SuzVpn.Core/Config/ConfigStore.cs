using System.Text;
using System.Text.Json;
using SuzVpn.Core.Models;

namespace SuzVpn.Core.Config;

/// <summary>Loads and saves non-secret client settings. Tokens live only in Windows Credential Manager.</summary>
public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public ConfigStore(string? baseDirectory = null)
    {
        BaseDirectory = baseDirectory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SUZ VPN");
        ConfigPath = Path.Combine(BaseDirectory, "client.json");
    }

    public string BaseDirectory { get; }
    public string ConfigPath { get; }

    public AppConfig Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath, Encoding.UTF8);
                var config = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (config is not null)
                {
                    return config.Normalize();
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Fall through to defaults; the caller logs that config could not be read.
            LastLoadError = ex;
        }

        return new AppConfig().Normalize();
    }

    public Exception? LastLoadError { get; private set; }

    public void Save(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        config.Normalize();
        Directory.CreateDirectory(BaseDirectory);
        var json = JsonSerializer.Serialize(config, JsonOptions);
        var temp = ConfigPath + ".tmp";
        File.WriteAllText(temp, json, new UTF8Encoding(false));
        File.Move(temp, ConfigPath, overwrite: true);
    }
}
