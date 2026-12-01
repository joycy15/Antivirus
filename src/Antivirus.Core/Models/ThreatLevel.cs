namespace Antivirus.Core.Models;

/// <summary>
/// Niveau de risque attribué à un fichier ou à un événement.
/// L'ordre des valeurs compte : plus le nombre est grand, plus la menace est grave.
/// </summary>
public enum ThreatLevel
{
    Faible = 0,
    Moyen = 1,
    Eleve = 2,
    Critique = 3
}
