using Antivirus.Core;
using Antivirus.Signatures.Database;

namespace Antivirus.UI.Services;

/// <summary>
/// Mise à jour des signatures branchée sur la vraie base SQLite du module Signatures (Dev 1).
/// - La date affichée est celle de la dernière modification de la base (« Base du ... »).
/// - « Mettre à jour » importe le fichier <c>signatures.txt</c> (format sha256;nom;niveau) s'il est présent
///   dans le dossier de données de l'application.
/// </summary>
public sealed class SignatureDatabaseUpdateService : IUpdateService
{
    private readonly SignatureStore _store;
    private readonly string _databasePath;
    private readonly string _importFilePath;
    private readonly ISecurityEventSink _eventSink;

    public SignatureDatabaseUpdateService(
        SignatureStore store, string databasePath, string importFilePath, ISecurityEventSink eventSink)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _databasePath = databasePath ?? throw new ArgumentNullException(nameof(databasePath));
        _importFilePath = importFilePath ?? throw new ArgumentNullException(nameof(importFilePath));
        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));
    }

    public DateTime? SignaturesDate =>
        File.Exists(_databasePath) ? File.GetLastWriteTime(_databasePath) : null;

    public async Task<bool> UpdateAsync(CancellationToken ct = default)
    {
        if (!File.Exists(_importFilePath))
        {
            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow, "Antivirus.Signatures", "SignatureUpdateFailed", ThreatLevel.Faible,
                _importFilePath, "Aucun fichier signatures.txt à importer : base inchangée."));
            return false;
        }

        try
        {
            int added = await _store.ImportFileAsync(_importFilePath, ct);
            // Le fichier SQLite n'est pas toujours modifié si rien n'a été ajouté : on le « touche »
            // pour que la date affichée reflète la dernière vérification.
            if (File.Exists(_databasePath)) File.SetLastWriteTime(_databasePath, DateTime.Now);

            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow, "Antivirus.Signatures", "SignatureUpdateSucceeded", ThreatLevel.Faible,
                _importFilePath, $"{added} signature(s) ajoutée(s) à la base."));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow, "Antivirus.Signatures", "SignatureUpdateFailed", ThreatLevel.Moyen,
                _importFilePath, $"Échec de l'import des signatures : {ex.Message}"));
            return false;
        }
    }
}
