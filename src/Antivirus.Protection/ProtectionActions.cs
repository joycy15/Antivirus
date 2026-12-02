using Antivirus.Core;

namespace Antivirus.Protection;

/// <summary>Façade des actions utilisateur : applique les garde-fous et journalise chaque mutation de quarantaine.</summary>
public sealed class ProtectionActions
{
    private readonly EncryptedQuarantineManager _quarantine;
    private readonly ISecurityEventSink _eventSink;
    private readonly SystemPathGuard _pathGuard;

    public ProtectionActions(EncryptedQuarantineManager quarantine, ISecurityEventSink eventSink, SystemPathGuard? pathGuard = null)
    {
        _quarantine = quarantine ?? throw new ArgumentNullException(nameof(quarantine));
        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));
        _pathGuard = pathGuard ?? new SystemPathGuard();
    }

    public async Task<QuarantineItem> QuarantineAsync(string filePath, ThreatLevel level = ThreatLevel.Eleve,
        CancellationToken cancellationToken = default)
    {
        string fullPath = Path.GetFullPath(filePath);
        _pathGuard.EnsureAllowed(fullPath, "mise en quarantaine");
        QuarantineItem item = await _quarantine.QuarantineAsync(fullPath, level, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        _eventSink.Emit(new SecurityEvent(DateTime.UtcNow, "Protection", "FichierMisEnQuarantaine",
            item.Level, fullPath, $"Fichier isolé et chiffré. Référence : {item.Id:N}. SHA-256: {item.Sha256}"));
        return item;
    }

    public async Task RestoreAsync(Guid id, string? destinationPath = null, bool overwrite = false,
        CancellationToken cancellationToken = default)
    {
        QuarantineItem item = (await _quarantine.ListAsync(cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(entry => entry.Id == id)
            ?? throw new FileNotFoundException("Élément de quarantaine introuvable.");
        string destination = Path.GetFullPath(destinationPath ?? item.OriginalPath);
        _pathGuard.EnsureAllowed(destination, "restauration");
        await _quarantine.RestoreAsync(id, destination, overwrite, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        _eventSink.Emit(new SecurityEvent(DateTime.UtcNow, "Protection", "FichierRestaure",
            item.Level, destination, $"Fichier restauré après vérification SHA-256 : {item.Sha256}"));
    }

    public async Task DeletePermanentlyAsync(Guid id, CancellationToken cancellationToken = default)
    {
        QuarantineItem item = (await _quarantine.ListAsync(cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(entry => entry.Id == id)
            ?? throw new FileNotFoundException("Élément de quarantaine introuvable.");
        await _quarantine.DeleteAsync(id, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        _eventSink.Emit(new SecurityEvent(DateTime.UtcNow, "Protection", "QuarantaineSupprimee",
            item.Level, item.OriginalPath, $"Copie chiffrée supprimée sur demande explicite. SHA-256: {item.Sha256}"));
    }
}
