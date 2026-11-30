using Antivirus.Core.Models;

namespace Antivirus.Core.Interfaces;

/// <summary>
/// Moteur de détection par signatures (module Dev 1).
/// Les autres modules ne dépendent que de cette interface, jamais de l'implémentation.
/// </summary>
public interface ISignatureEngine
{
    /// <summary>Analyse un fichier et renvoie un résultat explicable (jamais d'exception pour un fichier illisible).</summary>
    Task<ScanResult> ScanAsync(string filePath, CancellationToken cancellationToken = default);
}
