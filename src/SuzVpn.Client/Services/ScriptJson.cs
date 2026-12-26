using System.Text.Json;

namespace SuzVpn.Client.Services;

/// <summary>Small helpers for the JSON envelopes emitted by the PowerShell helper scripts.</summary>
internal static class ScriptJson
{
    public static bool TryParse(string? stdout, out JsonDocument? document)
    {
        document = null;
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return false;
        }

        var start = stdout.IndexOf('{');
        var end = stdout.LastIndexOf('}');
        if (start < 0 || end <= start)
        {
            return false;
        }

        try
        {
            document = JsonDocument.Parse(stdout[start..(end + 1)]);
            return document.RootElement.ValueKind == JsonValueKind.Object;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static bool TryGetBool(JsonElement root, string name, out bool value)
    {
        value = false;
        if (root.TryGetProperty(name, out var property))
        {
            if (property.ValueKind == JsonValueKind.True)
            {
                value = true;
                return true;
            }

            if (property.ValueKind == JsonValueKind.False)
            {
                return true;
            }
        }

        return false;
    }

    public static string? GetString(JsonElement root, string name)
    {
        if (root.TryGetProperty(name, out var property) && property.ValueKind == JsonValueKind.String)
        {
            return property.GetString();
        }

        return null;
    }

    public static int GetInt(JsonElement root, string name)
    {
        if (root.TryGetProperty(name, out var property))
        {
            if (property.ValueKind == JsonValueKind.Number && property.TryGetInt32(out var number))
            {
                return number;
            }

            if (property.ValueKind == JsonValueKind.String && int.TryParse(property.GetString(), out var parsed))
            {
                return parsed;
            }
        }

        return 0;
    }

    /// <summary>Enumerates an array property, tolerating a single object/string produced by older PowerShell builds.</summary>
    public static IEnumerable<JsonElement> EnumerateArray(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var property))
        {
            yield break;
        }

        if (property.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in property.EnumerateArray())
            {
                yield return item;
            }

            yield break;
        }

        if (property.ValueKind is JsonValueKind.Object or JsonValueKind.String)
        {
            yield return property;
        }
    }
}
