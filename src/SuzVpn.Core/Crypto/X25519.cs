using System.Numerics;
using System.Security.Cryptography;

namespace SuzVpn.Core.Crypto;

/// <summary>
/// RFC 7748 X25519 implementation (constant-time structure, BigInteger field arithmetic).
/// Used only for a handful of key operations per session; correctness and testability take priority over speed.
/// </summary>
public static class X25519
{
    private const int KeySize = 32;
    private static readonly BigInteger Prime = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger A24 = 121665;
    private static readonly byte[] BasePoint = { 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

    public static void Clamp(Span<byte> scalar)
    {
        if (scalar.Length != KeySize)
        {
            throw new ArgumentException("X25519 scalars must be 32 bytes.", nameof(scalar));
        }

        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
    }

    public static byte[] GeneratePrivateKey()
    {
        var key = RandomNumberGenerator.GetBytes(KeySize);
        Clamp(key);
        return key;
    }

    public static byte[] GetPublicKey(ReadOnlySpan<byte> privateKey) => ScalarMult(privateKey, BasePoint);

    public static byte[] SharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey) => ScalarMult(privateKey, peerPublicKey);

    public static byte[] ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> uCoordinate)
    {
        if (scalar.Length != KeySize)
        {
            throw new ArgumentException("X25519 scalar must be 32 bytes.", nameof(scalar));
        }

        if (uCoordinate.Length != KeySize)
        {
            throw new ArgumentException("X25519 u-coordinate must be 32 bytes.", nameof(uCoordinate));
        }

        Span<byte> k = stackalloc byte[KeySize];
        scalar.CopyTo(k);
        Clamp(k);

        Span<byte> u = stackalloc byte[KeySize];
        uCoordinate.CopyTo(u);
        u[31] &= 127;

        var x1 = DecodeLittleEndian(u) % Prime;
        BigInteger x2 = 1, z2 = 0, x3 = x1, z3 = 1;
        var swap = 0;

        for (var t = 254; t >= 0; t--)
        {
            var kt = (int)((k[t >> 3] >> (t & 7)) & 1);
            swap ^= kt;
            ConditionalSwap(swap, ref x2, ref x3);
            ConditionalSwap(swap, ref z2, ref z3);
            swap = kt;

            var a = AddMod(x2, z2);
            var aa = MulMod(a, a);
            var b = SubMod(x2, z2);
            var bb = MulMod(b, b);
            var e = SubMod(aa, bb);
            var c = AddMod(x3, z3);
            var d = SubMod(x3, z3);
            var da = MulMod(d, a);
            var cb = MulMod(c, b);

            x3 = MulMod(AddMod(da, cb), AddMod(da, cb));
            z3 = MulMod(x1, MulMod(SubMod(da, cb), SubMod(da, cb)));
            x2 = MulMod(aa, bb);
            z2 = MulMod(e, AddMod(aa, MulMod(A24, e)));
        }

        ConditionalSwap(swap, ref x2, ref x3);
        ConditionalSwap(swap, ref z2, ref z3);

        var result = MulMod(x2, ModPow(z2, Prime - 2));
        return EncodeLittleEndian(result);
    }

    private static void ConditionalSwap(int swap, ref BigInteger a, ref BigInteger b)
    {
        if (swap == 1)
        {
            (a, b) = (b, a);
        }
    }

    private static BigInteger AddMod(BigInteger a, BigInteger b) => (a + b) % Prime;

    private static BigInteger SubMod(BigInteger a, BigInteger b)
    {
        var r = (a - b) % Prime;
        return r.Sign < 0 ? r + Prime : r;
    }

    private static BigInteger MulMod(BigInteger a, BigInteger b) => (a * b) % Prime;

    private static BigInteger ModPow(BigInteger value, BigInteger exponent)
    {
        BigInteger result = 1;
        var b = value % Prime;
        var e = exponent;
        while (e > 0)
        {
            if (!e.IsEven)
            {
                result = MulMod(result, b);
            }

            b = MulMod(b, b);
            e >>= 1;
        }

        return result;
    }

    private static BigInteger DecodeLittleEndian(ReadOnlySpan<byte> data) => new(data, isUnsigned: true, isBigEndian: false);

    private static byte[] EncodeLittleEndian(BigInteger value)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: false);
        var output = new byte[KeySize];
        Array.Copy(bytes, output, Math.Min(bytes.Length, KeySize));
        return output;
    }
}
