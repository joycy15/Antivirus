using System.Security.Cryptography;
using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class SignatureUpdateService : IUpdateService
{
    private readonly string _sourcePath;
    private readonly string _targetPath;
    private readonly ISecurityEventSink _eventSink;
    private readonly SemaphoreSlim _mutex = new(1, 1);

    public DateTime? SignaturesDate { get; private set; }

    public SignatureUpdateService(
        string? sourcePath,
        string? targetPath,
        ISecurityEventSink eventSink)
    {
        _sourcePath = string.IsNullOrWhiteSpace(sourcePath)
            ? Path.Combine(AppContext.BaseDirectory, "data", "signatures-feed.json")
            : sourcePath;

        _targetPath = string.IsNullOrWhiteSpace(targetPath)
            ? Path.Combine(AppContext.BaseDirectory, "data", "signatures.json")
            : targetPath;

        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));

        if (File.Exists(_targetPath))
        {
            SignaturesDate = File.GetLastWriteTimeUtc(_targetPath);
        }
    }

    public async Task<bool> UpdateAsync(CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        try
        {
            if (!File.Exists(_sourcePath))
            {
                _eventSink.Emit(new SecurityEvent(
                    DateTime.UtcNow,
                    "Antivirus.Services",
                    "SignatureUpdateFailed",
                    ThreatLevel.Moyen,
                    _sourcePath,
                    "Source de mise à jour des signatures introuvable."));
                return false;
            }

            var content = await File.ReadAllTextAsync(_sourcePath, ct);
            if (string.IsNullOrWhiteSpace(content))
            {
                _eventSink.Emit(new SecurityEvent(
                    DateTime.UtcNow,
                    "Antivirus.Services",
                    "SignatureUpdateFailed",
                    ThreatLevel.Moyen,
                    _sourcePath,
                    "Source de mise à jour des signatures vide."));
                return false;
            }

            // Vérifie que la source est un JSON valide avant de remplacer la base locale
            using var _ = JsonDocument.Parse(content);

            var targetDir = Path.GetDirectoryName(_targetPath);
            if (!string.IsNullOrWhiteSpace(targetDir))
            {
                Directory.CreateDirectory(targetDir);
            }

            await File.WriteAllTextAsync(_targetPath, content, ct);
            var hash = ComputeSha256Hex(content);
            SignaturesDate = DateTime.UtcNow;

            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow,
                "Antivirus.Services",
                "SignatureUpdateSucceeded",
                ThreatLevel.Faible,
                _targetPath,
                $"Base de signatures mise à jour (SHA-256: {hash[..12]}...)."));

            return true;
        }
        catch (Exception ex)
        {
            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow,
                "Antivirus.Services",
                "SignatureUpdateFailed",
                ThreatLevel.Eleve,
                _sourcePath,
                $"Échec de mise à jour des signatures : {ex.Message}"));
            return false;
        }
        finally
        {
            _mutex.Release();
        }
    }

    private static string ComputeSha256Hex(string text)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(text);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
