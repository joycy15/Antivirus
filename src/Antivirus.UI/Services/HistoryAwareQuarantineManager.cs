using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.UI.Services;

/// <summary>
/// Enveloppe la quarantaine chiffrée (Dev 3) : quand un fichier est isolé, la menace correspondante
/// est marquée « en quarantaine » dans l'historique, pour que les compteurs restent cohérents.
/// </summary>
public sealed class HistoryAwareQuarantineManager : IQuarantineManager
{
    private readonly IQuarantineManager _inner;
    private readonly ScanHistoryStore _history;

    public HistoryAwareQuarantineManager(IQuarantineManager inner, ScanHistoryStore history)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _history = history ?? throw new ArgumentNullException(nameof(history));
        _inner.Changed += (_, e) => Changed?.Invoke(this, e);
    }

    public event EventHandler? Changed;

    public async Task<QuarantineItem> QuarantineAsync(string path, ThreatLevel level, CancellationToken ct = default)
    {
        QuarantineItem item = await _inner.QuarantineAsync(path, level, ct);
        await _history.MarkQuarantinedAsync(path, ct);
        return item;
    }

    public Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken ct = default)
        => _inner.ListAsync(ct);

    public Task RestoreAsync(Guid id, CancellationToken ct = default)
        => _inner.RestoreAsync(id, ct);

    public Task DeleteAsync(Guid id, CancellationToken ct = default)
        => _inner.DeleteAsync(id, ct);
}
