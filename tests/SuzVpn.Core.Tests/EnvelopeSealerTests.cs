using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SuzVpn.Core.Crypto;
using Xunit;

namespace SuzVpn.Core.Tests;

public class EnvelopeSealerTests
{
    private const string RequestId = "req_20261226_abcdef12";

    [Fact]
    public void SealOpen_RoundTrips_WithDocumentedWireShape_AndFreshEphemeralKeys()
    {
        var recipientPrivate = X25519.GeneratePrivateKey();
        var recipientPublic = EnvelopeSealer.EncodePublicKey(recipientPrivate);
        var plaintext = Encoding.UTF8.GetBytes("{\"connection\":{\"presharedKey\":\"unit-test-marker\"}}");

        var first = EnvelopeSealer.Seal(plaintext, recipientPublic, RequestId);
        var second = EnvelopeSealer.Seal(plaintext, recipientPublic, RequestId);

        Assert.Equal(EnvelopeSealer.CurrentVersion, first.Version);
        Assert.Equal("X25519-HKDF-SHA256-AES-256-GCM", first.Algorithm);
        Assert.True(EnvelopeSealer.TryDecodePublicKey(first.EphemeralPublicKey, out var ephemeral));
        Assert.Equal(32, ephemeral.Length);
        Assert.NotEqual(first.EphemeralPublicKey, second.EphemeralPublicKey);
        Assert.NotEqual(first.Nonce, second.Nonce);
        Assert.NotEqual(first.Ciphertext, second.Ciphertext);

        var json = JsonSerializer.Serialize(first);
        Assert.DoesNotContain("unit-test-marker", json, StringComparison.Ordinal);
        Assert.DoesNotContain("presharedKey", json, StringComparison.OrdinalIgnoreCase);
        using (var document = JsonDocument.Parse(json))
        {
            var root = document.RootElement;
            Assert.Equal(1, root.GetProperty("v").GetInt32());
            Assert.Equal(EnvelopeSealer.Algorithm, root.GetProperty("alg").GetString());
            Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("ephemeralPublicKey").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("nonce").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("ciphertext").GetString()));
        }

        Assert.Equal(plaintext, EnvelopeSealer.Open(first, recipientPrivate, RequestId));
        Assert.Equal(plaintext, EnvelopeSealer.Open(second, recipientPrivate, RequestId));
    }

    [Fact]
    public void SealOpen_SupportsSuppliedEphemeralKey_WithoutModifyingCallerBuffer()
    {
        var recipientPrivate = X25519.GeneratePrivateKey();
        var recipientPublic = EnvelopeSealer.EncodePublicKey(recipientPrivate);
        var ephemeralPrivate = X25519.GeneratePrivateKey();
        var original = ephemeralPrivate.ToArray();
        var plaintext = Encoding.UTF8.GetBytes("session envelope");

        var sealedEnvelope = EnvelopeSealer.Seal(plaintext, recipientPublic, RequestId, ephemeralPrivate);

        Assert.Equal(original, ephemeralPrivate);
        Assert.Equal(EnvelopeSealer.EncodePublicKey(ephemeralPrivate), sealedEnvelope.EphemeralPublicKey);
        Assert.Equal(plaintext, EnvelopeSealer.Open(sealedEnvelope, recipientPrivate, RequestId));
    }

    [Fact]
    public void Open_RejectsTamperedCiphertextTagNonceEphemeralKeyAndMetadata()
    {
        var recipientPrivate = X25519.GeneratePrivateKey();
        var recipientPublic = EnvelopeSealer.EncodePublicKey(recipientPrivate);
        var sealedEnvelope = EnvelopeSealer.Seal(Encoding.UTF8.GetBytes("top secret session"), recipientPublic, RequestId);

        var tamperedCiphertext = Clone(sealedEnvelope);
        var cipherBytes = Convert.FromBase64String(tamperedCiphertext.Ciphertext);
        cipherBytes[0] ^= 0x01;
        tamperedCiphertext.Ciphertext = Convert.ToBase64String(cipherBytes);
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(tamperedCiphertext, recipientPrivate, RequestId));

        var tamperedTag = Clone(sealedEnvelope);
        var tagBytes = Convert.FromBase64String(tamperedTag.Ciphertext);
        tagBytes[^1] ^= 0x80;
        tamperedTag.Ciphertext = Convert.ToBase64String(tagBytes);
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(tamperedTag, recipientPrivate, RequestId));

        var tamperedNonce = Clone(sealedEnvelope);
        var nonceBytes = Convert.FromBase64String(tamperedNonce.Nonce);
        nonceBytes[0] ^= 0x01;
        tamperedNonce.Nonce = Convert.ToBase64String(nonceBytes);
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(tamperedNonce, recipientPrivate, RequestId));

        var swappedEphemeral = Clone(sealedEnvelope);
        swappedEphemeral.EphemeralPublicKey = EnvelopeSealer.EncodePublicKey(X25519.GeneratePrivateKey());
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(swappedEphemeral, recipientPrivate, RequestId));

        var wrongAlgorithm = Clone(sealedEnvelope);
        wrongAlgorithm.Algorithm = "none";
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(wrongAlgorithm, recipientPrivate, RequestId));

        var wrongVersion = Clone(sealedEnvelope);
        wrongVersion.Version = 2;
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(wrongVersion, recipientPrivate, RequestId));
    }

    [Fact]
    public void Open_BindsRequestIdAndRecipientKey()
    {
        var recipientPrivate = X25519.GeneratePrivateKey();
        var recipientPublic = EnvelopeSealer.EncodePublicKey(recipientPrivate);
        var sealedEnvelope = EnvelopeSealer.Seal(Encoding.UTF8.GetBytes("session envelope"), recipientPublic, RequestId);

        Assert.Throws<SealedEnvelopeException>(() =>
            EnvelopeSealer.Open(sealedEnvelope, recipientPrivate, RequestId + "_other"));

        var otherPrivate = X25519.GeneratePrivateKey();
        Assert.Throws<SealedEnvelopeException>(() =>
            EnvelopeSealer.Open(sealedEnvelope, otherPrivate, RequestId));
    }

    [Fact]
    public void Open_RejectsMissingOrMalformedEnvelope()
    {
        var recipientPrivate = X25519.GeneratePrivateKey();
        var recipientPublic = EnvelopeSealer.EncodePublicKey(recipientPrivate);
        var sealedEnvelope = EnvelopeSealer.Seal(Encoding.UTF8.GetBytes("session envelope"), recipientPublic, RequestId);

        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(null, recipientPrivate, RequestId));

        var missing = Clone(sealedEnvelope);
        missing.Ciphertext = string.Empty;
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(missing, recipientPrivate, RequestId));

        var badBase64 = Clone(sealedEnvelope);
        badBase64.EphemeralPublicKey = "not base64!!!";
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(badBase64, recipientPrivate, RequestId));

        var nonCanonical = Clone(sealedEnvelope);
        nonCanonical.Nonce = " " + nonCanonical.Nonce;
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(nonCanonical, recipientPrivate, RequestId));

        var tagOnly = Clone(sealedEnvelope);
        tagOnly.Ciphertext = Convert.ToBase64String(new byte[16]);
        Assert.Throws<SealedEnvelopeException>(() => EnvelopeSealer.Open(tagOnly, recipientPrivate, RequestId));

        Assert.Throws<ArgumentException>(() => EnvelopeSealer.Open(sealedEnvelope, new byte[16], RequestId));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-key")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")] // 32 zero bytes
    [InlineData("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")] // low-order point u=1
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=")] // non-canonical base64 variant
    public void TryDecodePublicKey_RejectsMalformedAndLowOrderKeys(string? candidate)
    {
        Assert.False(EnvelopeSealer.TryDecodePublicKey(candidate, out var key));
        Assert.Empty(key);
    }

    [Fact]
    public void Seal_RejectsInvalidRecipientAndRequestId()
    {
        var plaintext = Encoding.UTF8.GetBytes("session");
        var lowOrder = Convert.ToBase64String(new byte[32]);
        Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal(plaintext, lowOrder, RequestId));
        Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal(plaintext, "not-a-key", RequestId));

        var validPublic = EnvelopeSealer.EncodePublicKey(X25519.GeneratePrivateKey());
        Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal(plaintext, validPublic, ""));
        Assert.Throws<ArgumentException>(() => EnvelopeSealer.Seal(plaintext, validPublic, "req_bad|id"));
    }

    private static SealedEnvelope Clone(SealedEnvelope source) => new()
    {
        Version = source.Version,
        Algorithm = source.Algorithm,
        EphemeralPublicKey = source.EphemeralPublicKey,
        Nonce = source.Nonce,
        Ciphertext = source.Ciphertext
    };
}
