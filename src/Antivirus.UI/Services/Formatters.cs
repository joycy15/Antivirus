using System.Globalization;
using Antivirus.Core;

namespace Antivirus.UI.Services;

public static class Formatters
{
    public static readonly CultureInfo Fr = new("fr-FR");

    public static string Number(long n) => n.ToString("N0", Fr);

    public static string LevelLabel(ThreatLevel l) => l switch
    {
        ThreatLevel.Critique => "Critique",
        ThreatLevel.Eleve => "Élevé",
        ThreatLevel.Moyen => "Moyen",
        _ => "Faible"
    };

    public static string ScanTypeLabel(ScanType t) => t switch
    {
        ScanType.Rapide => "Analyse rapide",
        ScanType.Complete => "Analyse complète",
        _ => "Analyse personnalisée"
    };

    public static string StateLabel(IncidentState s) => s switch
    {
        IncidentState.Ouvert => "Ouvert",
        IncidentState.EnCoursAnalyse => "En cours d'analyse",
        _ => "Clos"
    };

    public static string TimeAgo(DateTime d)
    {
        var span = DateTime.Now - d;
        if (span.TotalMinutes < 1) return "à l'instant";
        if (span.TotalMinutes < 60) return $"il y a {(int)span.TotalMinutes} min";
        if (span.TotalHours < 24) return $"il y a {(int)span.TotalHours} h";
        return $"il y a {(int)span.TotalDays} j";
    }

    public static string DateLabel(DateTime d)
    {
        var today = DateTime.Today;
        if (d.Date == today) return $"Aujourd'hui · {d:HH:mm}";
        if (d.Date == today.AddDays(-1)) return $"Hier · {d:HH:mm}";
        return $"{d.ToString("d MMM", Fr)} · {d:HH:mm}";
    }

    public static string DayWord(DateTime d)
    {
        if (d.Date == DateTime.Today) return "aujourd'hui";
        if (d.Date == DateTime.Today.AddDays(-1)) return "hier";
        return d.ToString("d MMM", Fr);
    }

    public static string Duration(TimeSpan t)
        => t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss") : t.ToString(@"mm\:ss");

    public static string Percent(double ratio) => $"{Math.Round(ratio * 100):0} %";
}
