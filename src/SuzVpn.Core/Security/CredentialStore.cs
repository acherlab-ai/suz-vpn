using System.Runtime.InteropServices;
using System.Text;

namespace SuzVpn.Core.Security;

public interface ICredentialStore
{
    string? GetSecret(string key);
    void SetSecret(string key, string value);
    void DeleteSecret(string key);
    bool HasSecret(string key);
}

public sealed class InMemoryCredentialStore : ICredentialStore
{
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    public string? GetSecret(string key) => _values.TryGetValue(key, out var value) ? value : null;

    public void SetSecret(string key, string value) => _values[key] = value;

    public void DeleteSecret(string key) => _values.Remove(key);

    public bool HasSecret(string key) => _values.ContainsKey(key);
}

/// <summary>
/// Persists tokens as generic credentials in Windows Credential Manager (per-user vault).
/// No token is ever written to appsettings, logs, or source code.
/// </summary>
public sealed class WindowsCredentialStore : ICredentialStore
{
    private const int CredTypeGeneric = 1;
    private const int CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;
    private const int MaxBlobSize = 5 * 2560;

    public string? GetSecret(string key)
    {
        EnsureWindows();
        var target = BuildTarget(key);
        if (!CredReadW(target, CredTypeGeneric, 0, out var credentialPtr))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ErrorNotFound)
            {
                return null;
            }

            throw new CredentialStoreException($"Không đọc được Credential Manager (mã lỗi {error}).");
        }

        try
        {
            var credential = Marshal.PtrToStructure<NativeCredential>(credentialPtr);
            if (credential.CredentialBlob == IntPtr.Zero || credential.CredentialBlobSize == 0)
            {
                return string.Empty;
            }

            var bytes = new byte[credential.CredentialBlobSize];
            Marshal.Copy(credential.CredentialBlob, bytes, 0, bytes.Length);
            return Encoding.Unicode.GetString(bytes);
        }
        finally
        {
            CredFree(credentialPtr);
        }
    }

    public void SetSecret(string key, string value)
    {
        EnsureWindows();
        ArgumentException.ThrowIfNullOrEmpty(key);
        ArgumentNullException.ThrowIfNull(value);

        var bytes = Encoding.Unicode.GetBytes(value);
        if (bytes.Length > MaxBlobSize)
        {
            throw new CredentialStoreException("Giá trị quá lớn để lưu trong Windows Credential Manager.");
        }

        var targetPtr = Marshal.StringToCoTaskMemUni(BuildTarget(key));
        var userPtr = Marshal.StringToCoTaskMemUni(Environment.UserName);
        var blob = Marshal.AllocCoTaskMem(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            var credential = new NativeCredential
            {
                Type = CredTypeGeneric,
                TargetName = targetPtr,
                CredentialBlobSize = (uint)bytes.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
                UserName = userPtr
            };

            if (!CredWriteW(ref credential, 0))
            {
                var error = Marshal.GetLastWin32Error();
                throw new CredentialStoreException($"Không ghi được Credential Manager (mã lỗi {error}).");
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(blob);
            Marshal.FreeCoTaskMem(targetPtr);
            Marshal.FreeCoTaskMem(userPtr);
        }
    }

    public void DeleteSecret(string key)
    {
        EnsureWindows();
        var target = BuildTarget(key);
        if (!CredDeleteW(target, CredTypeGeneric, 0))
        {
            var error = Marshal.GetLastWin32Error();
            if (error != ErrorNotFound)
            {
                throw new CredentialStoreException($"Không xóa được Credential Manager (mã lỗi {error}).");
            }
        }
    }

    public bool HasSecret(string key) => !string.IsNullOrEmpty(GetSecret(key));

    public static string BuildTarget(string key) => $"SUZVPN/{key}";

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows Credential Manager chỉ khả dụng trên Windows.");
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeCredential
    {
        public uint Flags;
        public int Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredReadW(string target, int type, int reservedFlag, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWriteW(ref NativeCredential userCredential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDeleteW(string target, int type, int flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);
}

public sealed class CredentialStoreException : Exception
{
    public CredentialStoreException(string message) : base(message)
    {
    }

    public CredentialStoreException(string message, Exception inner) : base(message, inner)
    {
    }
}
