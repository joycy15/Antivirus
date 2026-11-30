namespace Antivirus.Core.Models;

/// <summary>
/// Résultat de l'analyse d'un fichier par un moteur (signatures, IA, ou résultat fusionné).
/// </summary>
/// <param name="FilePath">Chemin complet du fichier analysé.</param>
/// <param name="EngineName">Nom du moteur qui a produit ce résultat (par exemple "Signatures").</param>
/// <param name="Level">Niveau de risque.</param>
/// <param name="Score">Score de menace entre 0.0 (sain) et 1.0 (très dangereux).</param>
/// <param name="Evidences">Liste des preuves qui expliquent le score.</param>
/// <param name="Sha256">Empreinte SHA-256 du fichier en hexadécimal minuscule, si elle est connue.</param>
/// <param name="IsDegraded">Vrai si le moteur n'a pas pu faire une analyse complète.</param>
/// <param name="ErrorMessage">Message d'erreur éventuel (fichier verrouillé, inaccessible, etc.).</param>
public sealed record ScanResult(
    string FilePath,
    string EngineName,
    ThreatLevel Level,
    double Score,
    IReadOnlyList<Evidence> Evidences,
    string? Sha256 = null,
    bool IsDegraded = false,
    string? ErrorMessage = null);
