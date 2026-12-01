using Antivirus.Core;

namespace Antivirus.Signatures.Engine;

/// <summary>
/// Combine plusieurs moteurs du module Signatures (signatures + heuristique) en un seul
/// <see cref="ISignatureEngine"/> : niveau et score les plus élevés, preuves cumulées.
/// C'est cette classe que les autres modules reçoivent par injection de dépendances.
/// </summary>
public sealed class CompositeSignatureEngine : ISignatureEngine
{
    public const string Name = "Signatures+Heuristique";

    private readonly IReadOnlyList<ISignatureEngine> _engines;

    public CompositeSignatureEngine(params ISignatureEngine[] engines)
    {
        if (engines is null || engines.Length == 0)
        {
            throw new ArgumentException("Au moins un moteur est requis.", nameof(engines));
        }

        _engines = engines;
    }

    public IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, CancellationToken cancellationToken = default)
        => ScanSupport.ScanFolderAsync(this, folder, cancellationToken);

    public async Task<ScanResult> ScanFileAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var results = new List<ScanResult>();
        foreach (var engine in _engines)
        {
            results.Add(await engine.ScanFileAsync(filePath, cancellationToken));
        }

        var usable = results.Where(r => !r.IsDegraded).ToList();
        if (usable.Count == 0)
        {
            // Tous les moteurs ont échoué : on renvoie le premier résultat dégradé (avec son motif).
            return results[0];
        }

        string? sha256 = usable.Select(r => r.File.Sha256).FirstOrDefault(h => h is not null);
        FileMetadata metadata = usable[0].File with { Sha256 = sha256 };

        return new ScanResult(
            metadata,
            usable.Max(r => r.Score),
            usable.Max(r => r.Level),
            usable.SelectMany(r => r.Evidence).ToList());
    }
}
