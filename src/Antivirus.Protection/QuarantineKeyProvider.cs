using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Antivirus.Protection;

public interface IQuarantineKeyProvider
{
    /// <summary>Retourne une copie de la clé AES-256; l'appelant doit l'effacer après usage.</summary>
    ValueTask<byte[]> GetKeyAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Stocke la clé AES uniquement sous forme protégée par DPAPI pour l'utilisateur Windows courant.
/// La clé en clair n'est présente qu'en mémoire pendant l'opération.
/// </summary>
public sealed class DpapiQuarantineKeyProvider : IQuarantineKeyProvider
{
    private const int KeyLength = 32;
    private const uint UiForbidden = 0x1;
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Antivirus.Protection.QuarantineKey.v1");
    private readonly string _keyPath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public DpapiQuarantineKeyProvider(string? keyFilePath = null)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _keyPath = Path.GetFullPath(keyFilePath ?? Path.Combine(localAppData, "Antivirus", "Protection", "quarantine.key"));
    }

    public async ValueTask<byte[]> GetKeyAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("La clé protégée DPAPI est disponible uniquement sous Windows.");

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (File.Exists(_keyPath)) return await ReadProtectedKeyAsync(cancellationToken).ConfigureAwait(false);

            var directory = Path.GetDirectoryName(_keyPath) ?? throw new IOException("Dossier de clé DPAPI invalide.");
            Directory.CreateDirectory(directory);
            var key = RandomNumberGenerator.GetBytes(KeyLength);
            var protectedKey = Protect(key);
            var temporaryPath = _keyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                await File.WriteAllBytesAsync(temporaryPath, protectedKey, cancellationToken).ConfigureAwait(false);
                try { File.Move(temporaryPath, _keyPath); }
                catch (IOException) when (File.Exists(_keyPath))
                {
                    CryptographicOperations.ZeroMemory(key);
                    return await ReadProtectedKeyAsync(cancellationToken).ConfigureAwait(false);
                }
                return key.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(protectedKey);
                try { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); }
                catch (IOException) { }
            }
        }
        finally { _gate.Release(); }
    }

    private async Task<byte[]> ReadProtectedKeyAsync(CancellationToken cancellationToken)
    {
        var protectedKey = await File.ReadAllBytesAsync(_keyPath, cancellationToken).ConfigureAwait(false);
        try
        {
            var key = Unprotect(protectedKey);
            if (key.Length != KeyLength)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new CryptographicException("La clé DPAPI enregistrée n'a pas la longueur attendue.");
            }
            return key;
        }
        finally { CryptographicOperations.ZeroMemory(protectedKey); }
    }

    private static byte[] Protect(byte[] plaintext)
    {
        var input = CreateBlob(plaintext);
        var entropy = CreateBlob(Entropy);
        try
        {
            if (!CryptProtectData(ref input, "Antivirus quarantine key", ref entropy,
                    IntPtr.Zero, IntPtr.Zero, UiForbidden, out var output))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI n'a pas pu protéger la clé de quarantaine.");
            return CopyAndFree(output);
        }
        finally
        {
            FreeAndZero(input);
            FreeAndZero(entropy);
        }
    }

    private static byte[] Unprotect(byte[] protectedData)
    {
        var input = CreateBlob(protectedData);
        var entropy = CreateBlob(Entropy);
        try
        {
            if (!CryptUnprotectData(ref input, IntPtr.Zero, ref entropy,
                    IntPtr.Zero, IntPtr.Zero, UiForbidden, out var output))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI n'a pas pu déprotéger la clé de quarantaine.");
            return CopyAndFree(output);
        }
        finally
        {
            FreeAndZero(input);
            FreeAndZero(entropy);
        }
    }

    private static DataBlob CreateBlob(byte[] bytes)
    {
        var pointer = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, pointer, bytes.Length);
        return new DataBlob { Length = bytes.Length, Data = pointer };
    }

    private static byte[] CopyAndFree(DataBlob blob)
    {
        try
        {
            if (blob.Length <= 0 || blob.Length > 4096) throw new CryptographicException("Bloc DPAPI invalide.");
            var bytes = new byte[blob.Length];
            Marshal.Copy(blob.Data, bytes, 0, blob.Length);
            return bytes;
        }
        finally
        {
            if (blob.Data != IntPtr.Zero)
            {
                ZeroNative(blob.Data, blob.Length);
                _ = LocalFree(blob.Data);
            }
        }
    }

    private static void FreeAndZero(DataBlob blob)
    {
        if (blob.Data == IntPtr.Zero) return;
        ZeroNative(blob.Data, blob.Length);
        Marshal.FreeHGlobal(blob.Data);
    }

    private static void ZeroNative(IntPtr pointer, int length)
    {
        for (var i = 0; i < length; i++) Marshal.WriteByte(pointer, i, 0);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Length;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob dataIn, string? description, ref DataBlob optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, ref DataBlob optionalEntropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
