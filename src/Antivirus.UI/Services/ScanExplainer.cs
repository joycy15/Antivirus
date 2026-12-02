using Antivirus.Core;

namespace Antivirus.UI.Services;

/// <summary>Résumé en langage clair d'une analyse.</summary>
public sealed record ScanExplanation(string Headline, string Details, string Actions, string Note);

/// <summary>
/// Transforme le rapport brut d'une analyse (<see cref="ScanSummary"/>) en explication lisible par un
/// utilisateur non technique : état général, ce que les niveaux signifient, fichiers les plus
/// préoccupants et actions classées par urgence.
///
/// Les phrases sont produites par des règles (pas d'IA générative) : fonctionne hors ligne, ne transmet
/// aucun nom de fichier à l'extérieur et ne peut rien inventer qui ne soit pas dans le rapport.
/// </summary>
public static class ScanExplainer
{
    private const int MaxListedFiles = 3;

    private const string Disclaimer =
        "Ce résumé est produit automatiquement à partir des résultats de l'analyse. " +
        "Il aide à comprendre, mais ne remplace pas l'avis d'un expert en cas de doute.";

    public static ScanExplanation Explain(ScanSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);

        string partial = summary.IsDegraded
            ? "Un des moteurs d'analyse n'était pas disponible : l'analyse est partielle, certaines menaces ont pu passer inaperçues."
            : "";

        var detections = summary.Detections;
        if (detections.Count == 0)
        {
            return new ScanExplanation(
                $"Aucune menace détectée sur {summary.FilesScanned} {Plural(summary.FilesScanned, "fichier", "fichiers")} analysé(s).",
                partial.Length > 0 ? partial : "Les fichiers examinés ne présentent aucun indice suspect.",
                "Aucune action nécessaire. Relancez une analyse après avoir téléchargé de nouveaux fichiers.",
                Disclaimer);
        }

        int critical = detections.Count(d => d.Level == ThreatLevel.Critique);
        int high = detections.Count(d => d.Level == ThreatLevel.Eleve);
        int medium = detections.Count(d => d.Level == ThreatLevel.Moyen);

        string headline = critical > 0
            ? $"{detections.Count} {Plural(detections.Count, "fichier", "fichiers")} à traiter en priorité : " +
              $"{critical} {Plural(critical, "correspond", "correspondent")} à un logiciel malveillant connu."
            : high > 0
                ? $"{detections.Count} {Plural(detections.Count, "fichier", "fichiers")} à examiner : " +
                  $"{high} {Plural(high, "présente", "présentent")} plusieurs indices suspects."
                : $"{detections.Count} {Plural(detections.Count, "fichier", "fichiers")} à vérifier : un indice isolé, souvent un faux positif.";

        var details = new List<string>();
        if (critical > 0) details.Add($"• {critical} critique(s) : le fichier est identique à un malware déjà répertorié.");
        if (high > 0) details.Add($"• {high} de niveau élevé : plusieurs indices suspects sont réunis (par exemple un fichier compressé ou déguisé).");
        if (medium > 0) details.Add($"• {medium} de niveau moyen : un seul indice, souvent sans gravité.");

        var worst = detections
            .OrderByDescending(d => d.Level)
            .ThenByDescending(d => d.Score)
            .Take(MaxListedFiles)
            .ToList();

        details.Add("");
        details.Add("Fichiers les plus préoccupants :");
        foreach (var d in worst)
        {
            details.Add($"  - {Path.GetFileName(d.File.Path)} ({Formatters.LevelLabel(d.Level)}) : {Reason(d)}");
        }

        if (partial.Length > 0)
        {
            details.Add("");
            details.Add(partial);
        }

        var actions = new List<string>();
        int n = 1;
        if (critical > 0)
            actions.Add($"{n++}. Mettez immédiatement en quarantaine les fichiers critiques (page Menaces) et ne les ouvrez pas.");
        if (high > 0)
            actions.Add($"{n++}. Vérifiez d'où viennent les fichiers de niveau élevé. Si vous ne les reconnaissez pas, mettez-les en quarantaine.");
        if (medium > 0)
            actions.Add($"{n++}. Les fichiers de niveau moyen sont souvent des faux positifs : si vous connaissez le fichier, vous pouvez l'ignorer.");
        actions.Add($"{n}. Rien n'est supprimé automatiquement : un fichier mis en quarantaine peut être restauré depuis la page Quarantaine.");

        return new ScanExplanation(headline, string.Join("\n", details), string.Join("\n", actions), Disclaimer);
    }

    private static string Reason(ScanResult r)
    {
        var evidence = r.Evidence.FirstOrDefault(e => e.Weight > 0) ?? r.Evidence.FirstOrDefault();
        return evidence is null ? "indice non précisé." : evidence.Explanation;
    }

    private static string Plural(int count, string singular, string plural) => count > 1 ? plural : singular;
}
