using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;

namespace Antivirus.Signatures.Engine;

/// <summary>
/// Combine plusieurs moteurs du module Signatures (signatures + heuristique) en un seul
/// <see cref="ISignatureEngine"/> : niveau et score les plus élevés, preuves cumulées.
/// C'est cette classe que les autres modules recevront par injection de dépendances.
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

    public async Task<ScanResult> ScanAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var results = new List<ScanResult>();
        foreach (var engine in _engines)
        {
            results.Add(await engine.ScanAsync(filePath, cancellationToken));
        }

        var usable = results.Where(r => !r.IsDegraded).ToList();
        if (usable.Count == 0)
        {
            var first = results[0];
            return first with { EngineName = Name };
        }

        return new ScanResult(
            filePath,
            Name,
            usable.Max(r => r.Level),
            usable.Max(r => r.Score),
            usable.SelectMany(r => r.Evidences).ToList(),
            usable.Select(r => r.Sha256).FirstOrDefault(h => h is not null));
    }
}
