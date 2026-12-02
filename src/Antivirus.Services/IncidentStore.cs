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

    /// <summary>
    /// Ajoute des incidents en évitant les doublons : le moteur de corrélation est réévalué à chaque
    /// nouvel événement et recrée le même incident (même règle, même fichier) avec un nouvel Id.
    /// Si un incident non clos existe déjà pour la même règle et le même fichier, on met seulement
    /// à jour sa chronologie (son état et sa note sont conservés) au lieu d'en créer un nouveau.
    /// </summary>
    public async Task AddRangeAsync(IEnumerable<Incident> newIncidents, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(newIncidents);
        await _mutex.WaitAsync(ct);
        try
        {
            var changed = false;
            foreach (var incident in newIncidents)
            {
                if (_incidents.Any(existing => existing.Id == incident.Id))
                {
                    continue;
                }

                int index = _incidents.FindIndex(existing =>
                    existing.State != IncidentState.Clos && SameIncident(existing, incident));

                if (index >= 0)
                {
                    var current = _incidents[index];
                    if (incident.Timeline.Count > current.Timeline.Count)
                    {
                        _incidents[index] = current with
                        {
                            Timeline = incident.Timeline,
                            Severity = incident.Severity > current.Severity ? incident.Severity : current.Severity
                        };
                        changed = true;
                    }
                    continue;
                }

                _incidents.Add(incident);
                changed = true;
            }

            if (changed)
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

    private static bool SameIncident(Incident a, Incident b) =>
        string.Equals(a.Title, b.Title, StringComparison.Ordinal) &&
        string.Equals(a.FilePath ?? "", b.FilePath ?? "", StringComparison.OrdinalIgnoreCase);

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
            var loaded = JsonSerializer.Deserialize<List<Incident>>(json) ?? new List<Incident>();

            // Nettoie les doublons déjà enregistrés par les versions précédentes :
            // on garde, pour chaque (règle, fichier) non clos, l'incident à la chronologie la plus complète.
            var closed = loaded.Where(i => i.State == IncidentState.Clos);
            var open = loaded
                .Where(i => i.State != IncidentState.Clos)
                .GroupBy(i => (i.Title, Path: (i.FilePath ?? "").ToLowerInvariant()))
                .Select(g => g.OrderByDescending(i => i.State).ThenByDescending(i => i.Timeline.Count).First());

            _incidents = closed.Concat(open).ToList();

            if (_incidents.Count != loaded.Count)
            {
                SaveToDiskLocked();
            }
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
