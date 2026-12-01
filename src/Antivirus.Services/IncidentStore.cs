using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class IncidentStore : IIncidentStore
{
    private readonly string _storagePath;
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private List<Incident> _incidents = new();

    public event EventHandler? Changed;

    public IncidentStore(string? storagePath = null)
    {
        _storagePath = string.IsNullOrWhiteSpace(storagePath)
            ? Path.Combine(AppContext.BaseDirectory, "data", "incidents.json")
            : storagePath;

        LoadFromDisk();
    }

    public async Task<IReadOnlyList<Incident>> GetAllAsync(CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            return _incidents
                .OrderByDescending(i => i.CreatedAt)
                .ToList();
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task AddRangeAsync(IEnumerable<Incident> newIncidents, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(newIncidents);
        await _mutex.WaitAsync(ct);
        try
        {
            var added = false;
            foreach (var incident in newIncidents)
            {
                if (_incidents.Any(existing => existing.Id == incident.Id))
                {
                    continue;
                }

                _incidents.Add(incident);
                added = true;
            }

            if (added)
            {
                SaveToDiskLocked();
                Changed?.Invoke(this, EventArgs.Empty);
            }
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task<Incident?> UpdateStateAsync(Guid id, IncidentState state, string? note, CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            var index = _incidents.FindIndex(i => i.Id == id);
            if (index < 0)
            {
                return null;
            }

            var current = _incidents[index];
            var updatedNote = note ?? current.Note;
            var updated = current with { State = state, Note = updatedNote };
            _incidents[index] = updated;

            SaveToDiskLocked();
            Changed?.Invoke(this, EventArgs.Empty);
            return updated;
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
                _incidents = new List<Incident>();
                return;
            }

            var json = File.ReadAllText(_storagePath);
            var loaded = JsonSerializer.Deserialize<List<Incident>>(json);
            _incidents = loaded ?? new List<Incident>();
        }
        catch
        {
            _incidents = new List<Incident>();
        }
    }

    private void SaveToDiskLocked()
    {
        var dir = Path.GetDirectoryName(_storagePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(_incidents, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(_storagePath, json);
    }
}
