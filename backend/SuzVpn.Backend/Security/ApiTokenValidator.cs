using System.Security.Cryptography;
using System.Text;

namespace SuzVpn.Backend.Security;

public sealed class ApiTokenValidator
{
    private readonly byte[] _expectedHash;

    public ApiTokenValidator(string expectedToken)
    {
        if (string.IsNullOrWhiteSpace(expectedToken))
        {
            throw new ArgumentException("API token must not be empty.", nameof(expectedToken));
        }

        _expectedHash = Hash(expectedToken.Trim());
    }

    public bool IsValid(string? presentedToken)
    {
        if (string.IsNullOrWhiteSpace(presentedToken))
        {
            return false;
        }

        var presentedHash = Hash(presentedToken.Trim());
        return CryptographicOperations.FixedTimeEquals(_expectedHash, presentedHash);
    }

    private static byte[] Hash(string value) => SHA256.HashData(Encoding.UTF8.GetBytes(value));
}
