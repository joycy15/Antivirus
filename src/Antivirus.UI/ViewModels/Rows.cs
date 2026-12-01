using Antivirus.Core;
using Antivirus.UI.Services;

namespace Antivirus.UI.ViewModels;

public sealed class ScanRecordRow
{
    public ScanRecordRow(ScanRecord r)
    {
        Date = Formatters.DateLabel(r.StartedAt);
        Type = r.Type == ScanType.Personnalisee && r.Scope is not null
            ? $"Personnalisée · {r.Scope}" : Formatters.ScanTypeLabel(r.Type);
        Files = Formatters.Number(r.FilesScanned);
        Threats = r.Threats.ToString();
        HasThreats = r.Threats > 0;
        Duration = Formatters.Duration(r.Duration);
        Status = r.Status;
    }
    public string Date { get; }
    public string Type { get; }
    public string Files { get; }
    public string Threats { get; }
    public bool HasThreats { get; }
    public string Duration { get; }
    public string Status { get; }
}

public sealed class DetectionRow
{
    public DetectionRow(ScanResult r)
    {
        FileName = Path.GetFileName(r.File.Path);
        Folder = Path.GetDirectoryName(r.File.Path) ?? "";
        Level = r.Level;
        ScoreLabel = $"Score {Formatters.Percent(r.Score)}";
        Summary = r.Evidence.Count == 0 ? "Aucun indice" : string.Join(" · ", r.Evidence.Select(e => e.Name));
    }
    public string FileName { get; }
    public string Folder { get; }
    public ThreatLevel Level { get; }
    public string ScoreLabel { get; }
    public string Summary { get; }
}

public sealed class QuarantineRow
{
    public QuarantineRow(QuarantineItem i)
    {
        Item = i;
        FileName = Path.GetFileName(i.OriginalPath);
        Folder = Path.GetDirectoryName(i.OriginalPath) ?? "";
        DateLabel = Formatters.DateLabel(i.QuarantinedAt);
        ShortHash = i.Sha256.Length > 16 ? i.Sha256[..16] + "…" : i.Sha256;
    }
    public QuarantineItem Item { get; }
    public string FileName { get; }
    public string Folder { get; }
    public string DateLabel { get; }
    public string ShortHash { get; }
    public ThreatLevel Level => Item.Level;
}

public sealed class TimelineRow
{
    public TimelineRow(SecurityEvent e)
    {
        Time = Formatters.ToLocal(e.Date).ToString("HH:mm:ss");
        Source = e.Source;
        Type = e.Type;
        Detail = e.Detail;
        Severity = e.Severity;
    }
    public string Time { get; }
    public string Source { get; }
    public string Type { get; }
    public string Detail { get; }
    public ThreatLevel Severity { get; }
}

public sealed class EvidenceRow
{
    public EvidenceRow(Evidence e)
    {
        Name = e.Name;
        Weight = Formatters.Percent(e.Weight);
        Explanation = e.Explanation;
    }
    public string Name { get; }
    public string Weight { get; }
    public string Explanation { get; }
}

public sealed class IncidentRow
{
    public IncidentRow(Incident i)
    {
        Incident = i;
        Timeline = i.Timeline.OrderBy(e => e.Date).Select(e => new TimelineRow(e)).ToList();
        Evidence = i.Evidence.Select(e => new EvidenceRow(e)).ToList();
    }
    public Incident Incident { get; }
    public Guid Id => Incident.Id;
    public string Title => Incident.Title;
    public ThreatLevel Severity => Incident.Severity;
    public string StateLabel => Formatters.StateLabel(Incident.State);
    public string CreatedLabel => Formatters.DateLabel(Incident.CreatedAt);
    public string FileLabel => Incident.FilePath ?? "Dossier surveillé (pas de fichier unique)";
    public bool HasFile => Incident.FilePath is not null;
    public bool IsClosed => Incident.State == IncidentState.Clos;
    public IReadOnlyList<TimelineRow> Timeline { get; }
    public IReadOnlyList<EvidenceRow> Evidence { get; }
}
