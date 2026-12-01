using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;
using Antivirus.Signatures.Database;
using Antivirus.Signatures.Hashing;

namespace Antivirus.Signatures.Engine;

/// <summary>
/// Détection par signatures : calcule le SHA-256 du fichier puis le cherche dans la base.
/// N'échoue jamais sur un fichier illisible : renvoie un résultat « dégradé » explicite.
/// </summary>
public sealed class SignatureEngine : ISignatureEngine
{
    public const string Name = "Signatures";

    private readonly SignatureStore _store;
    private readonly Sha256FileHasher _hasher;
    private readonly ISecurityEventSink? _eventSink;

    public SignatureEngine(SignatureStore store, Sha256FileHasher hasher, ISecurityEventSink? eventSink = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _hasher = hasher ?? throw new ArgumentNullException(nameof(hasher));
        _eventSink = eventSink;
    }

    public async Task<ScanResult> ScanAsync(string filePath, CancellationToken cancellationToken = default)
    {
        string sha256;
        try
        {
            sha256 = await _hasher.ComputeHashAsync(filePath, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // L'annulation (OperationCanceledException) n'est volontairement pas interceptée.
            return new ScanResult(filePath ?? string.Empty, Name, ThreatLevel.Faible, 0.0,
                Array.Empty<Evidence>(), Sha256: null, IsDegraded: true, ErrorMessage: ex.Message);
        }

        SignatureEntry? match = await _store.FindAsync(sha256, cancellationToken);
        if (match is null)
        {
            return new ScanResult(filePath, Name, ThreatLevel.Faible, 0.0, Array.Empty<Evidence>(), sha256);
        }

        var evidence = new Evidence(
            "Signature connue",
            1.0,
            $"L'empreinte SHA-256 du fichier correspond à la menace connue « {match.Name} ».");

        _eventSink?.Publish(new SecurityEvent(
            DateTime.UtcNow, Name, "SignatureMatch", match.Level, filePath,
            $"{match.Name} (SHA-256 {sha256})"));

        return new ScanResult(filePath, Name, match.Level, 1.0, new[] { evidence }, sha256);
    }
}
