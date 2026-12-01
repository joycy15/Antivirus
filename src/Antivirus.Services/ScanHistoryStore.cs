using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class ScanHistoryStore : IScanHistory
{
    private readonly string _storagePath;
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private HistoryState _state = new();

    public ScanHistoryStore(string? storagePath = null)
    {
        _storagePath = string.IsNullOrWhiteSpace(storagePath)
            ? Path.Combine(AppContext.BaseDirectory, "data", "scan-history.json")
            : storagePath;

        LoadFromDisk();
    }

    public async Task<IReadOnlyList<ScanRecord>> GetScansAsync(int max, CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            var limit = Math.Max(0, max);
            return _state.Scans
                .OrderByDescending(s => s.StartedAt)
                .Take(limit)
                .ToList();
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task<IReadOnlyList<ThreatAlert>> GetThreatsAsync(CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            return _state.Threats
                .OrderByDescending(t => t.DetectedAt)
                .ToList();
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task<HistoryStats> GetStatsAsync(CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            var lastScan = _state.Scans.OrderByDescending(s => s.StartedAt).FirstOrDefault();
            var pending = _state.Threats.Count(t => !t.IsQuarantined);
            return new HistoryStats(
                _state.TotalFilesScanned,
                _state.Threats.Count,
                pending,
                lastScan?.StartedAt,
                lastScan?.Type);
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task<EngineActivity> GetActivityAsync(CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            return new EngineActivity(
                _state.SignatureHourly.ToList(),
                _state.AiHourly.ToList(),
                _state.SignatureMatches,
                _state.AiFlagged);
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task RecordAsync(ScanRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        await _mutex.WaitAsync(ct);
        try
        {
            _state.Scans.Add(record);
            _state.TotalFilesScanned += record.FilesScanned;
            SaveToDiskLocked();
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task RecordThreatAsync(ThreatAlert alert, bool fromSignature, bool fromAi, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        await _mutex.WaitAsync(ct);
        try
        {
            _state.Threats.Add(alert);
            var bucket = Math.Clamp(DateTime.Now.Hour % 12, 0, 11);

            if (fromSignature)
            {
                _state.SignatureMatches++;
                _state.SignatureHourly[bucket]++;
            }

            if (fromAi)
            {
                _state.AiFlagged++;
                _state.AiHourly[bucket]++;
            }

            SaveToDiskLocked();
        }
        finally
        {
            _mutex.Release();
        }
    }

    /// <summary>
    /// Marque comme « en quarantaine » les menaces enregistrées pour ce fichier
    /// (appelé quand l'utilisateur isole un fichier depuis l'interface).
    /// </summary>
    public async Task MarkQuarantinedAsync(string filePath, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        await _mutex.WaitAsync(ct);
        try
        {
            var changed = false;
            for (var i = 0; i < _state.Threats.Count; i++)
            {
                var threat = _state.Threats[i];
                if (!threat.IsQuarantined
                    && string.Equals(threat.FilePath, filePath, StringComparison.OrdinalIgnoreCase))
                {
                    _state.Threats[i] = threat with { IsQuarantined = true };
                    changed = true;
                }
            }

            if (changed)
            {
                SaveToDiskLocked();
            }
        }
        finally
        {
            _mutex.Release();
        }
    }

    private void LoadFromDisk()
    {
        try
        {
            if (!File.Exists(_storagePath))
            {
                _state = new HistoryState();
                return;
            }

            var json = File.ReadAllText(_storagePath);
            _state = JsonSerializer.Deserialize<HistoryState>(json) ?? new HistoryState();
            EnsureHourlyBuckets();
        }
        catch
        {
            _state = new HistoryState();
            EnsureHourlyBuckets();
        }
    }

    private void SaveToDiskLocked()
    {
        EnsureHourlyBuckets();
        var dir = Path.GetDirectoryName(_storagePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(_state, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(_storagePath, json);
    }

    private void EnsureHourlyBuckets()
    {
        if (_state.SignatureHourly.Count != 12)
        {
            _state.SignatureHourly = Enumerable.Repeat(0, 12).ToList();
        }

        if (_state.AiHourly.Count != 12)
        {
            _state.AiHourly = Enumerable.Repeat(0, 12).ToList();
        }
    }

    private sealed class HistoryState
    {
        public int TotalFilesScanned { get; set; }
        public int SignatureMatches { get; set; }
        public int AiFlagged { get; set; }
        public List<int> SignatureHourly { get; set; } = Enumerable.Repeat(0, 12).ToList();
        public List<int> AiHourly { get; set; } = Enumerable.Repeat(0, 12).ToList();
        public List<ScanRecord> Scans { get; set; } = new();
        public List<ThreatAlert> Threats { get; set; } = new();
    }
}
