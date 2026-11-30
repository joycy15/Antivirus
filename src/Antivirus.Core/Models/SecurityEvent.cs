namespace Antivirus.Core.Models;

/// <summary>
/// Événement de sécurité au format commun à tous les modules.
/// C'est la matière première du miniSOC : chaque module en émet, le journal les conserve,
/// les règles de corrélation les relient en incidents.
/// </summary>
/// <param name="DateUtc">Date et heure de l'événement, en UTC.</param>
/// <param name="Source">Module émetteur : "Signatures", "IA", "TempsReel", "Quarantaine"...</param>
/// <param name="Type">Type d'événement : "MenaceDetectee", "ScoreIA", "FichierModifie"...</param>
/// <param name="Severity">Gravité de l'événement.</param>
/// <param name="FilePath">Fichier concerné, s'il y en a un.</param>
/// <param name="Detail">Description lisible de l'événement.</param>
public sealed record SecurityEvent(
    DateTime DateUtc,
    string Source,
    string Type,
    ThreatLevel Severity,
    string? FilePath,
    string Detail);
