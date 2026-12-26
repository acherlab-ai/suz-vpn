using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace SuzVpn.Core.Crypto;

/// <summary>Wire format of an encrypted session envelope (published as a GitHub Actions artifact).</summary>
public sealed class SealedEnvelope
{
    [JsonPropertyName("v")]
    public int Version { get; set; } = EnvelopeSealer.CurrentVersion;

    [JsonPropertyName("alg")]
    public string Algorithm { get; set; } = EnvelopeSealer.Algorithm;

    [JsonPropertyName("ephemeralPublicKey")]
    public string EphemeralPublicKey { get; set; } = string.Empty;

    [JsonPropertyName("nonce")]
    public string Nonce { get; set; } = string.Empty;

    [JsonPropertyName("ciphertext")]
    public string Ciphertext { get; set; } = string.Empty;
}

public sealed class SealedEnvelopeException : Exception
{
    public SealedEnvelopeException(string message) : base(message)
    {
    }

    public SealedEnvelopeException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// Encrypts a session envelope (including the WireGuard preshared key) to a one-time X25519 public key.
/// The sender creates an ephemeral X25519 key pair; both sides derive an AES-256-GCM key with
/// HKDF-SHA256 over the X25519 shared secret, bound to the request id and both public keys.
/// The recipient private key never leaves the client device, so a public repository artifact stays confidential.
/// </summary>
public static class EnvelopeSealer
{
    public const int CurrentVersion = 1;
    public const string Algorithm = "X25519-HKDF-SHA256-AES-256-GCM";
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const string InfoPrefix = "suz-vpn/session-envelope/v1|";

    // RFC 7748 test scalar; used only to reject low-order X25519 public keys before creating a session.
    private static readonly byte[] ProbeScalar =
    {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };

    public static string EncodePublicKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != KeySize)
        {
            throw new ArgumentException("X25519 private key must be 32 bytes.", nameof(privateKey));
        }

        return Convert.ToBase64String(X25519.GetPublicKey(privateKey));
    }

    public static bool TryDecodePublicKey(string? base64, out byte[] publicKey)
    {
        publicKey = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(base64) || base64.Length != 44)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromBase64String(base64);
            if (bytes.Length != KeySize || !string.Equals(Convert.ToBase64String(bytes), base64, StringComparison.Ordinal))
            {
                return false;
            }

            var probe = X25519.SharedSecret(ProbeScalar, bytes);
            var valid = !IsAllZero(probe);
            CryptographicOperations.ZeroMemory(probe);
            if (!valid)
            {
                return false;
            }

            publicKey = bytes;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static SealedEnvelope Seal(byte[] plaintext, string recipientPublicKeyBase64, string requestId, ReadOnlySpan<byte> ephemeralPrivateKey = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ValidateRequestId(requestId);
        if (!TryDecodePublicKey(recipientPublicKeyBase64, out var recipientPublic))
        {
            throw new ArgumentException("Recipient public key must be a canonical base64 32-byte X25519 key.", nameof(recipientPublicKeyBase64));
        }

        byte[]? generatedPrivate = ephemeralPrivateKey.IsEmpty ? X25519.GeneratePrivateKey() : null;
        var ephemeralPrivate = generatedPrivate ?? ephemeralPrivateKey.ToArray();
        try
        {
            if (ephemeralPrivate.Length != KeySize)
            {
                throw new ArgumentException("Ephemeral X25519 private key must be 32 bytes.", nameof(ephemeralPrivateKey));
            }

            var ephemeralPublic = X25519.GetPublicKey(ephemeralPrivate);
            var shared = X25519.SharedSecret(ephemeralPrivate, recipientPublic);
            byte[]? key = null;
            try
            {
                if (IsAllZero(shared))
                {
                    throw new SealedEnvelopeException("Không tạo được khóa bí mật dùng chung cho envelope.");
                }

                key = DeriveKey(shared, recipientPublic, ephemeralPublic, requestId);
                var nonce = RandomNumberGenerator.GetBytes(NonceSize);
                var aad = BuildAssociatedData(requestId, recipientPublic, ephemeralPublic);
                var ciphertext = new byte[plaintext.Length];
                var tag = new byte[TagSize];
                using (var aes = new AesGcm(key, TagSize))
                {
                    aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                }

                var combined = new byte[ciphertext.Length + TagSize];
                ciphertext.CopyTo(combined, 0);
                tag.CopyTo(combined, ciphertext.Length);
                return new SealedEnvelope
                {
                    Version = CurrentVersion,
                    Algorithm = Algorithm,
                    EphemeralPublicKey = Convert.ToBase64String(ephemeralPublic),
                    Nonce = Convert.ToBase64String(nonce),
                    Ciphertext = Convert.ToBase64String(combined)
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(shared);
                if (key is not null)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ephemeralPrivate);
            if (generatedPrivate is not null)
            {
                CryptographicOperations.ZeroMemory(generatedPrivate);
            }
        }
    }

    public static byte[] Open(SealedEnvelope? envelope, ReadOnlySpan<byte> recipientPrivateKey, string requestId)
    {
        ValidateRequestId(requestId);
        if (envelope is null)
        {
            throw new SealedEnvelopeException("Thiếu envelope đã mã hóa.");
        }

        if (envelope.Version != CurrentVersion || !string.Equals(envelope.Algorithm, Algorithm, StringComparison.Ordinal))
        {
            throw new SealedEnvelopeException("Định dạng envelope đã mã hóa không được hỗ trợ.");
        }

        if (recipientPrivateKey.Length != KeySize)
        {
            throw new ArgumentException("X25519 private key must be 32 bytes.", nameof(recipientPrivateKey));
        }

        var ephemeralPublic = DecodeExact(envelope.EphemeralPublicKey, KeySize, "khóa tạm");
        var nonce = DecodeExact(envelope.Nonce, NonceSize, "nonce");
        var combined = DecodeExact(envelope.Ciphertext, null, "ciphertext");
        if (combined.Length <= TagSize)
        {
            throw new SealedEnvelopeException("Envelope đã mã hóa không hợp lệ.");
        }

        var recipientPublic = X25519.GetPublicKey(recipientPrivateKey);
        var shared = X25519.SharedSecret(recipientPrivateKey, ephemeralPublic);
        byte[]? key = null;
        try
        {
            if (IsAllZero(shared))
            {
                throw new SealedEnvelopeException("Envelope đã mã hóa không hợp lệ.");
            }

            key = DeriveKey(shared, recipientPublic, ephemeralPublic, requestId);
            var ciphertext = combined.AsSpan(0, combined.Length - TagSize);
            var tag = combined.AsSpan(combined.Length - TagSize, TagSize);
            var aad = BuildAssociatedData(requestId, recipientPublic, ephemeralPublic);
            var plaintext = new byte[ciphertext.Length];
            try
            {
                using var aes = new AesGcm(key, TagSize);
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                return plaintext;
            }
            catch (CryptographicException ex)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new SealedEnvelopeException("Không giải mã được envelope (sai khóa hoặc dữ liệu bị sửa).", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private static byte[] DecodeExact(string? base64, int? expectedLength, string label)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            throw new SealedEnvelopeException($"Envelope đã mã hóa thiếu {label}.");
        }

        try
        {
            var bytes = Convert.FromBase64String(base64);
            if ((expectedLength is not null && bytes.Length != expectedLength.Value) ||
                (expectedLength is null && bytes.Length == 0) ||
                !string.Equals(Convert.ToBase64String(bytes), base64, StringComparison.Ordinal))
            {
                throw new SealedEnvelopeException($"Envelope đã mã hóa có {label} không hợp lệ.");
            }

            return bytes;
        }
        catch (FormatException ex)
        {
            throw new SealedEnvelopeException($"Envelope đã mã hóa có {label} không hợp lệ.", ex);
        }
    }

    private static byte[] DeriveKey(byte[] shared, byte[] recipientPublic, byte[] ephemeralPublic, string requestId)
    {
        var salt = new byte[KeySize * 2];
        recipientPublic.CopyTo(salt, 0);
        ephemeralPublic.CopyTo(salt, KeySize);
        var info = Encoding.UTF8.GetBytes(InfoPrefix + requestId);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, KeySize, salt, info);
    }

    private static byte[] BuildAssociatedData(string requestId, byte[] recipientPublic, byte[] ephemeralPublic)
    {
        var text = InfoPrefix + requestId + "|" + Convert.ToBase64String(recipientPublic) + "|" + Convert.ToBase64String(ephemeralPublic);
        return Encoding.UTF8.GetBytes(text);
    }

    private static void ValidateRequestId(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > 128 ||
            requestId.Any(c => char.IsControl(c) || c == '|'))
        {
            throw new ArgumentException("Request id must be 1-128 printable characters without '|'.", nameof(requestId));
        }
    }

    private static bool IsAllZero(ReadOnlySpan<byte> data)
    {
        byte accumulator = 0;
        foreach (var value in data)
        {
            accumulator |= value;
        }

        return accumulator == 0;
    }
}
