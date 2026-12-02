using System.Diagnostics;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class ScanOrchestrator : IScanOrchestrator
{
    private readonly ISignatureEngine? _signatureEngine;
    private readonly IAiEngine? _aiEngine;
    private readonly ISecurityEventSink _eventSink;
    private readonly IScanHistory? _scanHistory;

    public ScanOrchestrator(
        ISignatureEngine? signatureEngine,
        IAiEngine? aiEngine,
        ISecurityEventSink eventSink,
        IScanHistory? scanHistory = null)
    {
        _signatureEngine = signatureEngine;
        _aiEngine = aiEngine;
        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));
        _scanHistory = scanHistory;
    }

    public async Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ct.ThrowIfCancellationRequested();

        var metadata = BuildMetadata(path);
        var isDegraded = _signatureEngine is null || _aiEngine is null;
        var evidence = new List<Evidence>();

        Task<ScanResult?> sigTask = RunEngineSafeAsync(_signatureEngine, "Antivirus.Signatures", path, ct);
        Task<ScanResult?> aiTask = RunEngineSafeAsync(_aiEngine, "Antivirus.AI", path, ct);

        await Task.WhenAll(sigTask, aiTask);

        var sigResult = await sigTask;
        var aiResult = await aiTask;

        if (_signatureEngine is not null && sigResult is null)
        {
            isDegraded = true;
            evidence.Add(new Evidence("MoteurSignaturesIndisponible", 0.0, "Le moteur de signatures a échoué ; analyse poursuivie en mode dégradé."));
        }

        if (_aiEngine is not null && aiResult is null)
        {
            isDegraded = true;
            evidence.Add(new Evidence("MoteurIaIndisponible", 0.0, "Le moteur IA a échoué ; analyse poursuivie en mode dégradé."));
        }

        if (sigResult is not null)
        {
            isDegraded |= sigResult.IsDegraded;
            evidence.AddRange(sigResult.Evidence);
        }

        if (aiResult is not null)
        {
            isDegraded |= aiResult.IsDegraded;
            if (!aiResult.NotApplicable)
            {
                evidence.AddRange(aiResult.Evidence);
            }
        }

        var sigScore = sigResult?.Score ?? 0.0;
        var aiScore = (aiResult is null || aiResult.NotApplicable) ? 0.0 : aiResult.Score;

        double globalScore;
        if (sigResult is not null && aiResult is not null && !aiResult.NotApplicable)
        {
            globalScore = Math.Max(Math.Max(sigScore, aiScore), Math.Min(1.0, 0.6 * sigScore + 0.4 * aiScore));
        }
        else
        {
            globalScore = Math.Max(sigScore, aiScore);
        }

        var maxLevel = ThreatLevel.Faible;
        if (sigResult is not null && sigResult.Level > maxLevel) maxLevel = sigResult.Level;
        if (aiResult is not null && !aiResult.NotApplicable && aiResult.Level > maxLevel) maxLevel = aiResult.Level;

        var computedLevel = ScoreToLevel(globalScore);
        var finalLevel = computedLevel > maxLevel ? computedLevel : maxLevel;
        var notApplicable = (sigResult?.NotApplicable ?? true) && (aiResult?.NotApplicable ?? true) && evidence.Count == 0 && !isDegraded;

        var merged = new ScanResult(
            sigResult?.File ?? aiResult?.File ?? metadata,
            Math.Round(globalScore, 4),
            finalLevel,
            evidence,
            isDegraded,
            notApplicable);

        if (finalLevel >= ThreatLevel.Moyen)
        {
            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow,
                "Antivirus.Services",
                "ScanDetection",
                finalLevel,
                path,
                $"Score global {merged.Score:P0} ({finalLevel}){(isDegraded ? " [Mode dégradé]" : string.Empty)}"));
        }

        return merged;
    }

    public async Task<ScanSummary> RunScanAsync(
        ScanType type,
        string? folder,
        IProgress<ScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var startedAt = DateTime.UtcNow;
        var sw = Stopwatch.StartNew();

        var roots = ResolveRoots(type, folder);
        var files = EnumerateAccessibleFiles(roots).ToList();
        var total = files.Count;

        var detections = new List<ScanResult>();
        var scanned = 0;
        var anyDegraded = _signatureEngine is null || _aiEngine is null;

        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            var result = await ScanFileAsync(file, ct);
            scanned++;
            anyDegraded |= result.IsDegraded;

            if (result.Level >= ThreatLevel.Moyen)
            {
                detections.Add(result);
            }

            var percent = total == 0 ? 100.0 : Math.Round((double)scanned / total * 100.0, 1);
            progress?.Report(new ScanProgress(scanned, detections.Count, file, percent));
        }

        sw.Stop();
        var status = anyDegraded ? "Terminée (mode dégradé)" : "Terminée";
        var scope = string.IsNullOrWhiteSpace(folder) ? type.ToString() : folder;

        if (_scanHistory is not null)
        {
            await _scanHistory.RecordAsync(
                new ScanRecord(startedAt, type, scope, scanned, detections.Count, sw.Elapsed, status),
                ct);
        }

        _eventSink.Emit(new SecurityEvent(
            DateTime.UtcNow,
            "Antivirus.Services",
            "ScanCompleted",
            detections.Count > 0 ? ThreatLevel.Moyen : ThreatLevel.Faible,
            scope,
            $"Analyse {type} terminée : {scanned} fichier(s), {detections.Count} menace(s)."));

        return new ScanSummary(
            type,
            scope,
            startedAt,
            scanned,
            detections.Count,
            sw.Elapsed,
            detections,
            anyDegraded);
    }

    private async Task<ScanResult?> RunEngineSafeAsync(IScanner? engine, string source, string path, CancellationToken ct)
    {
        if (engine is null)
        {
            return null;
        }

        try
        {
            return await engine.ScanFileAsync(path, ct);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _eventSink.Emit(new SecurityEvent(
                DateTime.UtcNow,
                source,
                "EngineError",
                ThreatLevel.Moyen,
                path,
                $"Erreur moteur ({source}) : {ex.Message}"));
            return null;
        }
    }

    private static ThreatLevel ScoreToLevel(double score) => score switch
    {
        >= 0.85 => ThreatLevel.Critique,
        >= 0.60 => ThreatLevel.Eleve,
        >= 0.30 => ThreatLevel.Moyen,
        _ => ThreatLevel.Faible
    };

    private static FileMetadata BuildMetadata(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Exists)
            {
                return new FileMetadata(path, info.Length, info.CreationTimeUtc, info.LastWriteTimeUtc, null);
            }
        }
        catch
        {
            // Tolérance aux fichiers verrouillés ou inaccessibles
        }

        return new FileMetadata(path, 0, DateTime.UtcNow, DateTime.UtcNow, null);
    }

    private static IEnumerable<string> ResolveRoots(ScanType type, string? folder)
    {
        if (!string.IsNullOrWhiteSpace(folder))
        {
            return new[] { folder };
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return type switch
        {
            ScanType.Rapide => new[]
            {
                Path.Combine(userProfile, "Downloads"),
                Path.Combine(userProfile, "Desktop"),
                Path.GetTempPath()
            }.Where(Directory.Exists),
            _ => Directory.Exists(userProfile) ? new[] { userProfile } : Array.Empty<string>()
        };
    }

    private static IEnumerable<string> EnumerateAccessibleFiles(IEnumerable<string> roots)
    {
        var opts = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            ReturnSpecialDirectories = false
        };

        foreach (var root in roots)
        {
            if (File.Exists(root))
            {
                yield return root;
                continue;
            }

            if (!Directory.Exists(root))
            {
                continue;
            }

            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFiles(root, "*", opts);
            }
            catch
            {
                continue;
            }

            foreach (var file in entries)
            {
                yield return file;
            }
        }
    }
}
