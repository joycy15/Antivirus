using Antivirus.Core;

namespace Antivirus.Services;

public sealed class AntivirusServicesContainer
{
    public SecurityEventCollector EventCollector { get; }
    public ISecurityEventSink EventSink => EventCollector;
    public CorrelationEngine CorrelationEngine { get; }
    public ICorrelationEngine Correlation => CorrelationEngine;
    public IncidentStore IncidentStore { get; }
    public ScanHistoryStore HistoryStore { get; }
    public IScanHistory History => HistoryStore;
    public SignatureUpdateService UpdateService { get; }
    public IncidentReportService ReportService { get; }
    public ScanOrchestrator Orchestrator { get; }

    public AntivirusServicesContainer(
        ISignatureEngine? signatureEngine = null,
        IAiEngine? aiEngine = null,
        string? dataDirectory = null,
        CorrelationOptions? correlationOptions = null)
    {
        var dir = string.IsNullOrWhiteSpace(dataDirectory)
            ? Path.Combine(AppContext.BaseDirectory, "data")
            : dataDirectory;

        EventCollector = new SecurityEventCollector(Path.Combine(dir, "events.jsonl"));
        CorrelationEngine = new CorrelationEngine(correlationOptions);
        IncidentStore = new IncidentStore(Path.Combine(dir, "incidents.json"));
        HistoryStore = new ScanHistoryStore(Path.Combine(dir, "scan-history.json"));
        UpdateService = new SignatureUpdateService(
            Path.Combine(dir, "signatures-feed.json"),
            Path.Combine(dir, "signatures.json"),
            EventCollector);
        ReportService = new IncidentReportService();
        Orchestrator = new ScanOrchestrator(signatureEngine, aiEngine, EventCollector, HistoryStore);

        EventCollector.EventEmitted += async (_, _) =>
        {
            try
            {
                var recent = EventCollector.GetRecentEvents(200);
                var detectedIncidents = CorrelationEngine.Evaluate(recent);
                if (detectedIncidents.Count > 0)
                {
                    await IncidentStore.AddRangeAsync(detectedIncidents);
                }
            }
            catch
            {
                // Évite toute exception non observée sur le flux événementiel
            }
        };
    }
}
