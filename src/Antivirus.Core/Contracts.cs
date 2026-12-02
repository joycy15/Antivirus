namespace Antivirus.Core;

public interface IScanner
{
    Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default);
    IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, CancellationToken ct = default);
}

public interface ISignatureEngine : IScanner { }

public interface IAiEngine : IScanner
{
    AiModelInfo GetModelInfo();
    Task<AiPrediction?> PredictAsync(string path, CancellationToken ct = default);
}

public interface IScanOrchestrator
{
    Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default);
    Task<ScanSummary> RunScanAsync(ScanType type, string? folder, IProgress<ScanProgress>? progress = null, CancellationToken ct = default);
}

public interface IFileMonitor
{
    bool IsRunning { get; }
    IReadOnlyList<string> WatchedFolders { get; }
    void Start();
    void Stop();
    void AddFolder(string folder);
    void RemoveFolder(string folder);
    event EventHandler<ThreatAlert>? AlertRaised;
    event EventHandler? StateChanged;
}

public interface IQuarantineManager
{
    Task<QuarantineItem> QuarantineAsync(string path, ThreatLevel level, CancellationToken ct = default);
    Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken ct = default);
    Task RestoreAsync(Guid id, CancellationToken ct = default);
    Task DeleteAsync(Guid id, CancellationToken ct = default);
    event EventHandler? Changed;
}

public interface IUpdateService
{
    DateTime? SignaturesDate { get; }
    Task<bool> UpdateAsync(CancellationToken ct = default);
}

public interface IScanHistory
{
    Task<IReadOnlyList<ScanRecord>> GetScansAsync(int max, CancellationToken ct = default);
    Task<IReadOnlyList<ThreatAlert>> GetThreatsAsync(CancellationToken ct = default);
    Task<HistoryStats> GetStatsAsync(CancellationToken ct = default);
    Task<EngineActivity> GetActivityAsync(CancellationToken ct = default);
    Task RecordAsync(ScanRecord record, CancellationToken ct = default);
}

public interface ISecurityEventSink
{
    void Emit(SecurityEvent securityEvent);
}

public interface ICorrelationEngine
{
    IReadOnlyList<Incident> Evaluate(IReadOnlyList<SecurityEvent> recentEvents);
}

public interface IIncidentStore
{
    Task<IReadOnlyList<Incident>> GetAllAsync(CancellationToken ct = default);
    Task<Incident?> UpdateStateAsync(Guid id, IncidentState state, string? note, CancellationToken ct = default);
    event EventHandler? Changed;
}
