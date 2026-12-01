using System.Net;
using System.Text;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class IncidentReportService
{
    public string BuildTextReport(Incident incident)
    {
        ArgumentNullException.ThrowIfNull(incident);

        var sb = new StringBuilder();
        sb.AppendLine("=== RAPPORT D'INCIDENT MINISOC ===");
        sb.AppendLine($"ID          : {incident.Id}");
        sb.AppendLine($"Titre       : {incident.Title}");
        sb.AppendLine($"Gravité     : {incident.Severity}");
        sb.AppendLine($"État        : {incident.State}");
        sb.AppendLine($"Créé le     : {incident.CreatedAt:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"Fichier     : {incident.FilePath ?? "Non spécifié"}");
        if (!string.IsNullOrWhiteSpace(incident.Note))
        {
            sb.AppendLine($"Note        : {incident.Note}");
        }

        sb.AppendLine();
        sb.AppendLine("--- Preuves ---");
        if (incident.Evidence.Count == 0)
        {
            sb.AppendLine("Aucune preuve enregistrée.");
        }
        else
        {
            foreach (var ev in incident.Evidence)
            {
                sb.AppendLine($"- [{ev.Name}] (poids: {ev.Weight:0.##}) : {ev.Explanation}");
            }
        }

        sb.AppendLine();
        sb.AppendLine("--- Chronologie des événements ---");
        if (incident.Timeline.Count == 0)
        {
            sb.AppendLine("Aucun événement dans la chronologie.");
        }
        else
        {
            foreach (var item in incident.Timeline.OrderBy(e => e.Date))
            {
                sb.AppendLine($"- {item.Date:HH:mm:ss} | {item.Source} | {item.Type} | {item.Severity} | {item.FilePath ?? "-"} | {item.Detail}");
            }
        }

        return sb.ToString();
    }

    public string BuildHtmlReport(Incident incident)
    {
        ArgumentNullException.ThrowIfNull(incident);
        static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\" />");
        sb.AppendLine($"<title>Incident {E(incident.Title)}</title>");
        sb.AppendLine("<style>body{font-family:Segoe UI,Arial,sans-serif;background:#11161d;color:#e6edf3;padding:24px;}h1,h2{color:#58a6ff;}table{width:100%;border-collapse:collapse;margin-top:12px;}th,td{border:1px solid #30363d;padding:8px;text-align:left;}</style>");
        sb.AppendLine("</head><body>");
        sb.AppendLine($"<h1>{E(incident.Title)}</h1>");
        sb.AppendLine($"<p><strong>ID :</strong> {E(incident.Id.ToString())} | <strong>Gravité :</strong> {E(incident.Severity.ToString())} | <strong>État :</strong> {E(incident.State.ToString())}</p>");
        sb.AppendLine($"<p><strong>Fichier concerné :</strong> {E(incident.FilePath ?? "Non spécifié")} | <strong>Date :</strong> {incident.CreatedAt:yyyy-MM-dd HH:mm:ss} UTC</p>");
        if (!string.IsNullOrWhiteSpace(incident.Note))
        {
            sb.AppendLine($"<p><strong>Note :</strong> {E(incident.Note)}</p>");
        }

        sb.AppendLine("<h2>Preuves</h2><ul>");
        foreach (var ev in incident.Evidence)
        {
            sb.AppendLine($"<li><strong>{E(ev.Name)}</strong> ({ev.Weight:0.##}) : {E(ev.Explanation)}</li>");
        }
        sb.AppendLine("</ul>");

        sb.AppendLine("<h2>Chronologie</h2><table><thead><tr><th>Heure</th><th>Source</th><th>Type</th><th>Gravité</th><th>Fichier</th><th>Détail</th></tr></thead><tbody>");
        foreach (var item in incident.Timeline.OrderBy(e => e.Date))
        {
            sb.AppendLine($"<tr><td>{item.Date:HH:mm:ss}</td><td>{E(item.Source)}</td><td>{E(item.Type)}</td><td>{E(item.Severity.ToString())}</td><td>{E(item.FilePath ?? "-")}</td><td>{E(item.Detail)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></body></html>");
        return sb.ToString();
    }

    public async Task ExportAsync(Incident incident, string outputPath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(incident);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);

        var dir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var isHtml = string.Equals(Path.GetExtension(outputPath), ".html", StringComparison.OrdinalIgnoreCase)
            || string.Equals(Path.GetExtension(outputPath), ".htm", StringComparison.OrdinalIgnoreCase);

        var content = isHtml ? BuildHtmlReport(incident) : BuildTextReport(incident);
        await File.WriteAllTextAsync(outputPath, content, Encoding.UTF8, ct);
    }
}
