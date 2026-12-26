using System.Security.Cryptography;

namespace SuzVpn.Core.Crypto;

public static class WireGuardKeys
{
    public const int KeyBytes = 32;

    public static Models.WireGuardKeyPair GenerateKeyPair()
    {
        var privateKey = X25519.GeneratePrivateKey();
        var publicKey = X25519.GetPublicKey(privateKey);
        return new Models.WireGuardKeyPair
        {
            PrivateKey = Convert.ToBase64String(privateKey),
            PublicKey = Convert.ToBase64String(publicKey)
        };
    }

    public static string GeneratePresharedKeyBase64() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyBytes));

    public static bool TryDecodeKey(string? base64, out byte[] key)
    {
        key = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(base64) || base64.Length != 44)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromBase64String(base64);
            if (bytes.Length != KeyBytes)
            {
                return false;
            }

            // A WireGuard key is canonical base64 (round-trips identically).
            if (!string.Equals(Convert.ToBase64String(bytes), base64, StringComparison.Ordinal))
            {
                return false;
            }

            key = bytes;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string DerivePublicKeyBase64(string privateKeyBase64)
    {
        if (!TryDecodeKey(privateKeyBase64, out var privateKey))
        {
            throw new ArgumentException("Invalid WireGuard private key.", nameof(privateKeyBase64));
        }

        return Convert.ToBase64String(X25519.GetPublicKey(privateKey));
    }
}
