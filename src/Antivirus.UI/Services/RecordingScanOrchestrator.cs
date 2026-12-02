using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.UI.Services;

/// <summary>
/// Enveloppe l'orchestrateur de Dev 5 : après chaque analyse, les détections sont inscrites dans
/// l'historique des menaces (page « Menaces détectées » et compteurs du tableau de bord).
/// L'orchestrateur lui-même n'enregistre que l'analyse (ScanRecord), pas les menaces.
/// </summary>
public sealed class RecordingScanOrchestrator : IScanOrchestrator
{
    private readonly IScanOrchestrator _inner;
    private readonly ScanHistoryStore _history;

    public RecordingScanOrchestrator(IScanOrchestrator inner, ScanHistoryStore history)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _history = history ?? throw new ArgumentNullException(nameof(history));
    }

    public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        => _inner.ScanFileAsync(path, ct);

    public async Task<ScanSummary> RunScanAsync(
        ScanType type,
        string? folder,
        IProgress<ScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        ScanSummary summary = await _inner.RunScanAsync(type, folder, progress, ct);

        foreach (ScanResult detection in summary.Detections)
        {
            string detail = string.Join(" ; ", detection.Evidence.Select(e => e.Explanation));
            var alert = new ThreatAlert(
                Guid.NewGuid(), detection.File.Path, detection.Level, detail, DateTime.Now, false);
            bool fromSignature = detection.Evidence.Any(e => e.Name == "Signature connue");
            await _history.RecordThreatAsync(alert, fromSignature, fromAi: false, ct);
        }

        return summary;
    }
}
