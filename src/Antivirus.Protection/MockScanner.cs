using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Antivirus.Core;

namespace Antivirus.Protection;

/// <summary>Scanner de démonstration inerte : reconnaît uniquement la chaîne de test EICAR officielle.</summary>
public sealed class MockScanner : IScanner
{
    private static readonly byte[] EicarMarker = System.Text.Encoding.ASCII.GetBytes(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    /// <summary>Reconnaît l'échantillon de test EICAR sans avoir à l'écrire sur disque.</summary>
    public static bool IsEicarTestSample(ReadOnlySpan<byte> content) => content.IndexOf(EicarMarker) >= 0;

    public async Task<ScanResult> ScanFileAsync(string filePath, CancellationToken cancellationToken = default)
    {
        string path = Path.GetFullPath(filePath);
        if (!File.Exists(path)) throw new FileNotFoundException("Fichier à analyser introuvable.", path);

        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] markerWindow = new byte[EicarMarker.Length];
        int windowCount = 0;
        byte[] buffer = new byte[81920];
        bool detected = false;
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buffer, 0, read);
            if (detected) continue;

            for (int i = 0; i < read && !detected; i++)
            {
                if (windowCount < markerWindow.Length)
                {
                    markerWindow[windowCount++] = buffer[i];
                }
                else
                {
                    Buffer.BlockCopy(markerWindow, 1, markerWindow, 0, markerWindow.Length - 1);
                    markerWindow[^1] = buffer[i];
                }

                detected = windowCount == EicarMarker.Length && markerWindow.AsSpan().SequenceEqual(EicarMarker);
            }
        }

        string digest = Convert.ToHexString(hash.GetHashAndReset());
        var info = new FileInfo(path);
        var metadata = new FileMetadata(path, info.Length, info.CreationTime, info.LastWriteTime, digest);

        return detected
            ? new ScanResult(metadata, 1.0, ThreatLevel.Critique,
                new[] { new Evidence("EICAR", 1.0, "Fichier de test EICAR détecté (signature de démonstration).") })
            : new ScanResult(metadata, 0.0, ThreatLevel.Faible, Array.Empty<Evidence>());
    }

    public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        string root = Path.GetFullPath(folder);
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);

        foreach (string file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            ScanResult result;
            try
            {
                result = await ScanFileAsync(file, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                result = new ScanResult(
                    new FileMetadata(file, 0, DateTime.MinValue, DateTime.MinValue, null),
                    0.0,
                    ThreatLevel.Moyen,
                    new[] { new Evidence("ScanFailed", 0, $"Fichier ignoré après une erreur de lecture : {ex.Message}") },
                    IsDegraded: true);
            }

            yield return result;
        }
    }
}
