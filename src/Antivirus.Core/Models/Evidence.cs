namespace Antivirus.Core.Models;

/// <summary>
/// Une preuve (une raison) qui a influencé la décision d'un moteur.
/// Exemple : "Entropie élevée", poids 0.30, explication en français.
/// </summary>
/// <param name="Name">Nom court de la preuve.</param>
/// <param name="Weight">Poids de la preuve dans la décision, entre 0.0 et 1.0.</param>
/// <param name="Explanation">Explication lisible par l'utilisateur, en français.</param>
public sealed record Evidence(string Name, double Weight, string Explanation);
