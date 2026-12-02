using System.Runtime.CompilerServices;
using Antivirus.Core;

namespace Antivirus.Signatures.Engine;

/// <summary>
/// Petites fonctions partagées par les moteurs du module : construction des métadonnées de fichier,
/// résultat « dégradé » (fichier illisible) et analyse d'un dossier entier.
/// Interne au module : les autres modules ne voient que <see cref="ISignatureEngine"/>.
/// </summary>
internal static class ScanSupport
{
    /// <summary>Construit les métadonnées d'un fichier sans jamais lever d'exception.</summary>
    public static FileMetadata BuildMetadata(string? filePath, string? sha256)
    {
        string path = filePath ?? string.Empty;
        try
        {
            var info = new FileInfo(path);
            if (info.Exists)
            {
                return new FileMetadata(path, info.Length, info.CreationTime, info.LastWriteTime, sha256);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or ArgumentException or NotSupportedException)
        {
            // Chemin invalide ou inaccessible : on renvoie des métadonnées vides ci-dessous.
        }

        return new FileMetadata(path, 0, DateTime.MinValue, DateTime.MinValue, sha256);
    }

    /// <summary>
    /// Résultat renvoyé quand le fichier est illisible (verrouillé, absent, accès refusé).
    /// Le motif est placé dans une preuve de poids 0 : il est donc visible dans l'interface.
    /// </summary>
    public static ScanResult Degraded(string? filePath, string reason) =>
        new(BuildMetadata(filePath, null), 0.0, ThreatLevel.Faible,
            new[] { new Evidence("Fichier illisible", 0.0, reason) },
            IsDegraded: true);

    /// <summary>Analyse tous les fichiers d'un dossier (sous-dossiers compris) avec le moteur donné.</summary>
    public static async IAsyncEnumerable<ScanResult> ScanFolderAsync(
        IScanner engine,
        string folder,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        if (!Directory.Exists(folder))
        {
            throw new DirectoryNotFoundException($"Dossier introuvable : {folder}");
        }

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true
        };

        foreach (string file in Directory.EnumerateFiles(folder, "*", options))
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return await engine.ScanFileAsync(file, cancellationToken);
        }
    }
}
