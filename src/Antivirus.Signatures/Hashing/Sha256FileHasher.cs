using System.Security.Cryptography;

namespace Antivirus.Signatures.Hashing;

/// <summary>
/// Calcule l'empreinte SHA-256 d'un fichier, en lisant le fichier par morceaux (en flux).
/// Un fichier de plusieurs Go n'est donc jamais chargé entièrement en mémoire.
/// </summary>
public sealed class Sha256FileHasher
{
    // Taille du tampon de lecture : 80 Ko, un bon compromis vitesse / mémoire.
    private const int BufferSize = 81920;

    /// <summary>
    /// Calcule le SHA-256 du fichier et le renvoie en hexadécimal minuscule (64 caractères).
    /// </summary>
    /// <param name="filePath">Chemin du fichier à analyser.</param>
    /// <param name="cancellationToken">Permet d'annuler le calcul (bouton « Annuler » de l'interface).</param>
    /// <exception cref="ArgumentException">Le chemin est vide ou nul.</exception>
    /// <exception cref="FileNotFoundException">Le fichier n'existe pas.</exception>
    /// <exception cref="UnauthorizedAccessException">Accès refusé au fichier.</exception>
    /// <exception cref="IOException">Le fichier est verrouillé ou illisible.</exception>
    /// <exception cref="OperationCanceledException">Le calcul a été annulé.</exception>
    public async Task<string> ComputeHashAsync(string filePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        cancellationToken.ThrowIfCancellationRequested();

        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("Fichier introuvable.", filePath);
        }

        // FileShare.ReadWrite | FileShare.Delete : on accepte de lire un fichier que
        // d'autres programmes utilisent déjà, ce qui est courant pour un antivirus.
        // FileOptions.SequentialScan : on prévient Windows qu'on lit le fichier du début à la fin.
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            BufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        // HashDataAsync lit le flux morceau par morceau et calcule le hash au fur et à mesure.
        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken);

        return Convert.ToHexStringLower(hash);
    }
}
