using Antivirus.Core;

namespace Antivirus.UI.Mocks;

public sealed class MockFileMonitor : IFileMonitor, IDisposable
{
    private readonly List<string> _folders = new()
    {
        @"C:\Users\Etudiant\Downloads", @"C:\Users\Etudiant\Documents", @"C:\Tests\Eicar"
    };
    private readonly Timer _timer;
    private int _counter;

    public MockFileMonitor() => _timer = new Timer(_ => Tick(), null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));

    public bool IsRunning { get; private set; } = true;
    public IReadOnlyList<string> WatchedFolders => _folders.ToList();
    public event EventHandler<ThreatAlert>? AlertRaised;
    public event EventHandler? StateChanged;

    public void Start() { IsRunning = true; StateChanged?.Invoke(this, EventArgs.Empty); }
    public void Stop() { IsRunning = false; StateChanged?.Invoke(this, EventArgs.Empty); }
    public void AddFolder(string folder) { if (!_folders.Contains(folder)) _folders.Add(folder); StateChanged?.Invoke(this, EventArgs.Empty); }
    public void RemoveFolder(string folder) { _folders.Remove(folder); StateChanged?.Invoke(this, EventArgs.Empty); }

    private void Tick()
    {
        if (!IsRunning || _folders.Count == 0) return;
        _counter++;
        var alert = new ThreatAlert(Guid.NewGuid(), Path.Combine(_folders[0], $"test_menace_{_counter}.exe"),
            ThreatLevel.Eleve, "IA : 89 % · Heuristique : 2 indices", DateTime.Now, false);
        lock (MockData.Threats) MockData.Threats.Insert(0, alert);
        AlertRaised?.Invoke(this, alert);
    }

    public void Dispose() => _timer.Dispose();
}

public sealed class MockQuarantineManager : IQuarantineManager
{
    public event EventHandler? Changed;

    public Task<QuarantineItem> QuarantineAsync(string path, ThreatLevel level, CancellationToken ct = default)
    {
        var item = new QuarantineItem(Guid.NewGuid(), path, MockData.Hash(path), DateTime.Now, level);
        lock (MockData.Quarantine) MockData.Quarantine.Insert(0, item);
        lock (MockData.Threats)
        {
            var i = MockData.Threats.FindIndex(a => a.FilePath == path);
            if (i >= 0) MockData.Threats[i] = MockData.Threats[i] with { IsQuarantined = true };
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return Task.FromResult(item);
    }

    public Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken ct = default)
    {
        lock (MockData.Quarantine) return Task.FromResult<IReadOnlyList<QuarantineItem>>(MockData.Quarantine.ToList());
    }

    public Task RestoreAsync(Guid id, CancellationToken ct = default) => Remove(id);
    public Task DeleteAsync(Guid id, CancellationToken ct = default) => Remove(id);

    private Task Remove(Guid id)
    {
        lock (MockData.Quarantine) MockData.Quarantine.RemoveAll(q => q.Id == id);
        Changed?.Invoke(this, EventArgs.Empty);
        return Task.CompletedTask;
    }
}

public sealed class MockUpdateService : IUpdateService
{
    public DateTime? SignaturesDate { get; private set; } = new DateTime(2026, 11, 28);

    public async Task<bool> UpdateAsync(CancellationToken ct = default)
    {
        await Task.Delay(800, ct);
        SignaturesDate = DateTime.Today;
        return true;
    }
}

public sealed class MockScanHistory : IScanHistory
{
    public Task<IReadOnlyList<ScanRecord>> GetScansAsync(int max, CancellationToken ct = default)
    {
        var today = DateTime.Today;
        IReadOnlyList<ScanRecord> all = new List<ScanRecord>
        {
            new(today.AddHours(9).AddMinutes(12), ScanType.Rapide, null, 3_482, 2, new TimeSpan(0, 0, 41), "Terminée"),
            new(today.AddDays(-1).AddHours(22).AddMinutes(5), ScanType.Complete, null, 44_731, 5, new TimeSpan(0, 18, 22), "Terminée"),
            new(today.AddDays(-1).AddHours(13).AddMinutes(40), ScanType.Personnalisee, @"D:\Projets", 1_927, 0, new TimeSpan(0, 0, 58), "Terminée"),
            new(today.AddDays(-2).AddHours(8), ScanType.Rapide, null, 3_390, 0, new TimeSpan(0, 0, 39), "Terminée"),
            new(today.AddDays(-4).AddHours(20), ScanType.Complete, null, 44_200, 0, new TimeSpan(0, 17, 50), "Terminée"),
            new(today.AddDays(-6).AddHours(9), ScanType.Rapide, null, 3_351, 0, new TimeSpan(0, 0, 40), "Annulée"),
        };
        return Task.FromResult<IReadOnlyList<ScanRecord>>(all.Take(max).ToList());
    }

    public Task<IReadOnlyList<ThreatAlert>> GetThreatsAsync(CancellationToken ct = default)
    {
        lock (MockData.Threats) return Task.FromResult<IReadOnlyList<ThreatAlert>>(MockData.Threats.ToList());
    }

    public Task<HistoryStats> GetStatsAsync(CancellationToken ct = default)
    {
        int total, pending;
        lock (MockData.Threats) { total = MockData.Threats.Count; pending = MockData.Threats.Count(a => !a.IsQuarantined); }
        return Task.FromResult(new HistoryStats(48_213, total, pending, DateTime.Today.AddHours(9).AddMinutes(12), ScanType.Rapide));
    }

    public Task<EngineActivity> GetActivityAsync(CancellationToken ct = default)
        => Task.FromResult(new EngineActivity(
            new[] { 4, 5, 5, 6, 7, 6, 9, 8, 7, 8, 10, 9 },
            new[] { 2, 3, 2, 4, 3, 5, 4, 6, 5, 4, 8, 7 }, 3, 5));

    public Task RecordAsync(ScanRecord record, CancellationToken ct = default) => Task.CompletedTask;
}
