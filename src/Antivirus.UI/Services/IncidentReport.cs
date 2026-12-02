using System.Net;
using System.Text;
using Antivirus.Core;

namespace Antivirus.UI.Services;

/// <summary>Export d'un incident (chronologie + preuves) en texte ou HTML.</summary>
public static class IncidentReport
{
    public static string ToText(Incident i)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"RAPPORT D'INCIDENT — {i.Title}");
        sb.AppendLine($"Gravité : {Formatters.LevelLabel(i.Severity)}   État : {Formatters.StateLabel(i.State)}");
        sb.AppendLine($"Créé le : {i.CreatedAt:dd/MM/yyyy HH:mm}");
        if (i.FilePath is not null) sb.AppendLine($"Fichier : {i.FilePath}");
        if (!string.IsNullOrWhiteSpace(i.Note)) sb.AppendLine($"Note : {i.Note}");
        sb.AppendLine().AppendLine("CHRONOLOGIE");
        foreach (var e in i.Timeline.OrderBy(e => e.Date))
            sb.AppendLine($"  {e.Date:HH:mm:ss}  [{e.Source}] {e.Type} — {e.Detail}");
        sb.AppendLine().AppendLine("PREUVES");
        foreach (var ev in i.Evidence)
            sb.AppendLine($"  - {ev.Name} (poids {ev.Weight * 100:0} %) : {ev.Explanation}");
        sb.AppendLine().AppendLine("Une prédiction de l'IA est une estimation, pas une preuve.");
        return sb.ToString();
    }

    public static string ToHtml(Incident i)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport d'incident</title>");
        sb.AppendLine("<style>body{font-family:Segoe UI,sans-serif;background:#0a0e1f;color:#f2f4ff;max-width:820px;margin:32px auto;padding:0 16px}" +
                      "h1{font-size:22px}h2{font-size:16px;margin-top:28px;color:#2de0b9}table{border-collapse:collapse;width:100%}" +
                      "td,th{border-bottom:1px solid #1f2850;padding:8px;text-align:left;font-size:13px;vertical-align:top}.m{color:#8f97b8}</style></head><body>");
        sb.AppendLine($"<h1>{H(i.Title)}</h1>");
        sb.AppendLine($"<p class=\"m\">Gravité : {H(Formatters.LevelLabel(i.Severity))} · État : {H(Formatters.StateLabel(i.State))} · Créé le {i.CreatedAt:dd/MM/yyyy HH:mm}</p>");
        if (i.FilePath is not null) sb.AppendLine($"<p>Fichier : <code>{H(i.FilePath)}</code></p>");
        if (!string.IsNullOrWhiteSpace(i.Note)) sb.AppendLine($"<p>Note : {H(i.Note)}</p>");
        sb.AppendLine("<h2>Chronologie</h2><table><tr><th>Heure</th><th>Source</th><th>Type</th><th>Détail</th></tr>");
        foreach (var e in i.Timeline.OrderBy(e => e.Date))
            sb.AppendLine($"<tr><td>{e.Date:HH:mm:ss}</td><td>{H(e.Source)}</td><td>{H(e.Type)}</td><td>{H(e.Detail)}</td></tr>");
        sb.AppendLine("</table><h2>Preuves</h2><table><tr><th>Indice</th><th>Poids</th><th>Explication</th></tr>");
        foreach (var ev in i.Evidence)
            sb.AppendLine($"<tr><td>{H(ev.Name)}</td><td>{ev.Weight * 100:0} %</td><td>{H(ev.Explanation)}</td></tr>");
        sb.AppendLine("</table><p class=\"m\">Une prédiction de l'IA est une estimation, pas une preuve.</p></body></html>");
        return sb.ToString();
    }
}
