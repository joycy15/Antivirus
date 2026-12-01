using System.Security.Cryptography;
using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;

namespace Antivirus.Protection;

/// <summary>Scanner de démonstration inerte : reconnaît uniquement la chaîne de test EICAR officielle.</summary>
public sealed class MockScanner : IScanner
{
    private static readonly byte[] EicarMarker = System.Text.Encoding.ASCII.GetBytes(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    /// <summary>Reconnaît l'échantillon de test EICAR sans avoir à l'écrire sur disque.</summary>
    public static bool IsEicarTestSample(ReadOnlySpan<byte> content) => content.IndexOf(EicarMarker) >= 0;

    public async Task<ScanResult> ScanAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var path = Path.GetFullPath(filePath);
        if (!File.Exists(path)) throw new FileNotFoundException("Fichier à analyser introuvable.", path);
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var markerWindow = new byte[EicarMarker.Length];
        var windowCount = 0;
        var buffer = new byte[81920];
        var detected = false;
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            hash.AppendData(buffer, 0, read);
            if (!detected)
            {
                for (var i = 0; i < read && !detected; i++)
                {
                    if (windowCount < markerWindow.Length) markerWindow[windowCount++] = buffer[i];
                    else
                    {
                        Buffer.BlockCopy(markerWindow, 1, markerWindow, 0, markerWindow.Length - 1);
                        markerWindow[^1] = buffer[i];
                    }
                    detected = windowCount == EicarMarker.Length && markerWindow.AsSpan().SequenceEqual(EicarMarker);
                }
            }
        }
        var digest = Convert.ToHexString(hash.GetHashAndReset());
        return detected
            ? new ScanResult(path, "Protection.MockScanner", ThreatLevel.Critique, 1.0,
                new[] { new Evidence("EICAR", 1.0, "Fichier de test EICAR détecté (signature de démonstration).") }, digest)
            : new ScanResult(path, "Protection.MockScanner", ThreatLevel.Faible, 0.0, Array.Empty<Evidence>(), digest);
    }

    public async IAsyncEnumerable<ScanResult> ScanDirectoryAsync(string directoryPath,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var root = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);
        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            ScanResult result;
            try { result = await ScanAsync(file, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                result = new ScanResult(file, "Protection.MockScanner", ThreatLevel.Moyen, 0.0,
                    new[] { new Evidence("ScanFailed", 0, $"Fichier ignoré après une erreur de lecture : {ex.Message}") },
                    IsDegraded: true, ErrorMessage: ex.Message);
            }
            yield return result;
        }
    }
}
