using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Antivirus.Core;
using Microsoft.ML;
using Microsoft.ML.Data;

namespace Antivirus.AI;

/// <summary>
/// Moteur IA (Dev 2). Utilise le modèle LightGBM entraîné par Antivirus.AI.Trainer (models/mlnet_model.zip)
/// quand il est présent ET que son empreinte SHA-256 correspond à celle de référence
/// (fichier « mlnet_model.zip.sha256 » ou variable ANTIVIRUS_MODEL_SHA256).
/// Sinon, il retombe sur une formule heuristique de secours, et <see cref="GetModelInfo"/> le dit clairement
/// (IsLoaded = false) pour que l'interface n'affiche jamais un faux « modèle chargé ».
///
/// Seuils réglables sans recompiler (valeurs entre 0 et 1) :
///   ANTIVIRUS_AI_MEDIUM_THRESHOLD (0,40)  → niveau Moyen / classe Suspect
///   ANTIVIRUS_AI_HIGH_THRESHOLD   (0,70)  → niveau Élevé / classe Malveillant
///   ANTIVIRUS_AI_CRITICAL_THRESHOLD (0,90) → niveau Critique
/// </summary>
public sealed class AiEngine : IAiEngine
{
    private const string ModelFileName = "mlnet_model.zip";
    private const double FallbackMaxScore = 0.55;

    private readonly ISecurityEventSink _sink;
    private readonly string? _explicitModelPath;
    private readonly double _medium;
    private readonly double _high;
    private readonly double _critical;

    private readonly object _lock = new();

    // Cache des analyses : un fichier inchangé (même chemin, même taille, même date de modification)
    // n'est ni relu, ni re-haché, ni re-prédit. Utile pour la protection en temps réel et les analyses répétées.
    private const int MaxCacheEntries = 20_000;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private bool _loadAttempted;
    private PredictionEngine<AiModelInput, AiModelOutput>? _engine;
    private string? _modelPath;
    private ModelMetrics? _metrics;
    private string _status = "modèle non chargé";

    public AiEngine(ISecurityEventSink sink, string? modelPath = null)
    {
        _sink = sink;
        _explicitModelPath = modelPath;
        _medium = Threshold("ANTIVIRUS_AI_MEDIUM_THRESHOLD", 0.4);
        _high = Threshold("ANTIVIRUS_AI_HIGH_THRESHOLD", 0.7);
        _critical = Threshold("ANTIVIRUS_AI_CRITICAL_THRESHOLD", 0.9);
    }

    // ------------------------------------------------------------------------------------------
    //  IAiEngine
    // ------------------------------------------------------------------------------------------

    public AiModelInfo GetModelInfo()
    {
        EnsureLoaded();

        if (_engine is null || _modelPath is null)
        {
            return new AiModelInfo(
                Name: "Heuristique PE (secours)",
                Version: $"heuristique — {_status}",
                IsLoaded: false,
                HashVerified: false,
                TrainedAt: DateTime.MinValue,
                DatasetName: "—",
                BenignCount: 0, MalwareCount: 0,
                Precision: 0, Recall: 0, F1: 0,
                TruePositives: 0, FalsePositives: 0, FalseNegatives: 0, TrueNegatives: 0);
        }

        var m = _metrics;
        return new AiModelInfo(
            Name: "LightGBM (ML.NET)",
            Version: m?.Version ?? "1.0",
            IsLoaded: true,
            HashVerified: true,
            TrainedAt: m?.TrainedAt ?? File.GetLastWriteTime(_modelPath),
            DatasetName: m?.DatasetName ?? "inconnu",
            BenignCount: m?.BenignCount ?? 0,
            MalwareCount: m?.MalwareCount ?? 0,
            Precision: m?.Precision ?? 0,
            Recall: m?.Recall ?? 0,
            F1: m?.F1 ?? 0,
            TruePositives: m?.TruePositives ?? 0,
            FalsePositives: m?.FalsePositives ?? 0,
            FalseNegatives: m?.FalseNegatives ?? 0,
            TrueNegatives: m?.TrueNegatives ?? 0);
    }

    public Task<AiPrediction?> PredictAsync(string path, CancellationToken ct = default)
        => Task.Run(() => Inspect(path).Analysis?.Prediction, ct);

    public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        => Task.Run(() => ScanCore(path, ct), ct);

    public async IAsyncEnumerable<ScanResult> ScanFolderAsync(
        string folder, [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (!Directory.Exists(folder)) yield break;

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        foreach (var file in Directory.EnumerateFiles(folder, "*", options))
        {
            ct.ThrowIfCancellationRequested();
            if (!IsPeExtension(file)) continue;
            yield return await ScanFileAsync(file, ct);
        }
    }

    // ------------------------------------------------------------------------------------------
    //  Analyse
    // ------------------------------------------------------------------------------------------

    private sealed record Analysis(double Score, AiPrediction Prediction);

    /// <summary>Résultat mémorisé pour un fichier : Analysis = null signifie « pas un exécutable PE ».</summary>
    private sealed record CacheEntry(long Length, long WriteTicks, Analysis? Analysis, string? Sha256);

    private CacheEntry Inspect(string path)
    {
        long length = 0, ticks = 0;
        try
        {
            var fi = new FileInfo(path);
            if (fi.Exists)
            {
                length = fi.Length;
                ticks = fi.LastWriteTimeUtc.Ticks;
            }
        }
        catch
        {
            // Fichier inaccessible : on analyse sans cache.
        }

        if (length > 0 && _cache.TryGetValue(path, out var hit) && hit.Length == length && hit.WriteTicks == ticks)
        {
            return hit;
        }

        var analysis = Analyse(path);
        string? sha = analysis is null ? null : TryHash(path);
        var entry = new CacheEntry(length, ticks, analysis, sha);

        if (length > 0)
        {
            if (_cache.Count >= MaxCacheEntries) _cache.Clear();
            _cache[path] = entry;
        }

        return entry;
    }

    private ScanResult ScanCore(string path, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var meta = BuildMetadata(path);

        var entry = Inspect(path);
        var analysis = entry.Analysis;
        if (analysis is null)
        {
            // Pas un exécutable PE (ou illisible) : l'IA ne s'applique pas.
            return new ScanResult(meta, 0, ThreatLevel.Faible, Array.Empty<Evidence>(), false, true);
        }

        meta = meta with { Sha256 = entry.Sha256 };

        double score = analysis.Score;
        var level = LevelFor(score);
        var evidence = analysis.Prediction.TopFeatures
            .Select(f => new Evidence(
                $"IA:{f.Name}", f.Influence,
                $"{f.Name} : valeur normalisée {f.Influence:F2} (score IA global {score:F2})."))
            .ToList();

        // On n'inonde pas le journal du miniSOC : seuls les fichiers au moins « Moyen » y sont émis.
        if (score >= _medium)
        {
            _sink.Emit(new SecurityEvent(
                Date: DateTime.UtcNow,
                Source: "Antivirus.AI",
                Type: "AiPrediction",
                Severity: level,
                FilePath: path,
                Detail: $"IA score={score:F2} classe={analysis.Prediction.Class}"));
        }

        return new ScanResult(meta, score, level, evidence, IsDegraded: false, NotApplicable: false);
    }

    private Analysis? Analyse(string path)
    {
        if (!PeFeatureExtractor.TryExtract(path, out var f)) return null;

        double score = Score(f);
        var cls = score >= _high ? AiClass.Malveillant
                : score >= _medium ? AiClass.Suspect
                : AiClass.Benin;

        var features = new[]
        {
            new AiFeature("Entropie", Math.Clamp(f.Entropy / 8.0, 0, 1)),
            new AiFeature("Nombre de sections", Math.Clamp(f.SectionCount / 12.0, 0, 1)),
            new AiFeature("Table d'imports/exports", Math.Clamp(f.ImportCount / 20.0, 0, 1)),
            new AiFeature("Taille (log)", Math.Clamp(f.FileSizeLog / 8.0, 0, 1))
        }
        .OrderByDescending(x => x.Influence)
        .Take(3)
        .ToArray();

        return new Analysis(score, new AiPrediction(score, cls, features));
    }

    private double Score(PeFeatures f)
    {
        EnsureLoaded();

        if (_engine is not null)
        {
            lock (_lock) // PredictionEngine n'est pas thread-safe
            {
                var output = _engine.Predict(new AiModelInput
                {
                    FileSizeLog = (float)f.FileSizeLog,
                    Entropy = (float)f.Entropy,
                    SectionCount = (float)f.SectionCount,
                    ImportCount = (float)f.ImportCount
                });
                return Math.Clamp((double)output.Probability, 0, 1);
            }
        }

        // Formule de secours (aucun modèle valide disponible).
        // Plafonnée à 0,55 : une simple formule n'est pas un modèle entraîné, elle peut signaler un fichier
        // « Suspect » mais jamais le déclarer « Malveillant ». Sans ce plafond, les installateurs légitimes
        // très compressés (ex. CodeSetup.exe de VS Code) sortaient à 0,79 et créaient des incidents à tort.
        double wEntropy = Math.Clamp((f.Entropy - 6.5) * 0.35, 0, 0.5);
        double wSections = Math.Clamp((f.SectionCount - 4) * 0.05, 0, 0.2);
        double wSize = Math.Clamp((f.FileSizeLog - 5) * 0.05, 0, 0.15);
        return Math.Clamp(0.05 + wEntropy + wSections + wSize, 0, FallbackMaxScore);
    }

    private ThreatLevel LevelFor(double score)
        => score >= _critical ? ThreatLevel.Critique
         : score >= _high ? ThreatLevel.Eleve
         : score >= _medium ? ThreatLevel.Moyen
         : ThreatLevel.Faible;

    // ------------------------------------------------------------------------------------------
    //  Chargement et vérification du modèle
    // ------------------------------------------------------------------------------------------

    private void EnsureLoaded()
    {
        lock (_lock)
        {
            if (_loadAttempted) return;
            _loadAttempted = true;

            try
            {
                string? path = FindModelPath();
                if (path is null)
                {
                    _status = "fichier modèle absent";
                    return;
                }

                if (!VerifyHash(path, out string error))
                {
                    _status = error;
                    return;
                }

                var ml = new MLContext(seed: 42);
                var model = ml.Model.Load(path, out _);
                _engine = ml.Model.CreatePredictionEngine<AiModelInput, AiModelOutput>(model);
                _modelPath = path;
                _metrics = LoadMetrics(path);
                _status = "modèle chargé";
            }
            catch (Exception ex)
            {
                _engine = null;
                _status = $"modèle illisible ({ex.Message})";
            }
        }
    }

    private string? FindModelPath()
    {
        var candidates = new List<string>();

        string? env = Environment.GetEnvironmentVariable("ANTIVIRUS_MODEL_PATH");
        if (!string.IsNullOrWhiteSpace(env)) candidates.Add(env);
        if (!string.IsNullOrWhiteSpace(_explicitModelPath)) candidates.Add(_explicitModelPath!);

        candidates.Add(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AntivirusAI", "models", ModelFileName));

        foreach (string start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            var dir = new DirectoryInfo(start);
            while (dir is not null)
            {
                candidates.Add(Path.Combine(dir.FullName, "models", ModelFileName));
                dir = dir.Parent;
            }
        }

        return candidates.FirstOrDefault(File.Exists);
    }

    private static bool VerifyHash(string modelPath, out string error)
    {
        error = "";
        string? expected = Environment.GetEnvironmentVariable("ANTIVIRUS_MODEL_SHA256");
        string sidecar = modelPath + ".sha256";

        if (string.IsNullOrWhiteSpace(expected) && File.Exists(sidecar))
        {
            expected = File.ReadAllText(sidecar)
                .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault();
        }

        if (string.IsNullOrWhiteSpace(expected))
        {
            error = "empreinte SHA-256 de référence absente";
            return false;
        }

        using var stream = File.OpenRead(modelPath);
        string actual = Convert.ToHexString(SHA256.HashData(stream));
        if (!actual.Equals(expected.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            error = "vérification de l'empreinte échouée (modèle modifié ?)";
            return false;
        }

        return true;
    }

    private static ModelMetrics? LoadMetrics(string modelPath)
    {
        try
        {
            string path = Path.ChangeExtension(modelPath, ".metrics.json");
            if (!File.Exists(path)) return null;
            return JsonSerializer.Deserialize<ModelMetrics>(
                File.ReadAllText(path),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch
        {
            return null;
        }
    }

    // ------------------------------------------------------------------------------------------
    //  Utilitaires
    // ------------------------------------------------------------------------------------------

    private static bool IsPeExtension(string file)
        => Path.GetExtension(file).ToLowerInvariant() is ".exe" or ".dll" or ".sys" or ".scr" or ".ocx";

    private static FileMetadata BuildMetadata(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return fi.Exists
                ? new FileMetadata(path, fi.Length, fi.CreationTime, fi.LastWriteTime, null)
                : new FileMetadata(path, 0, DateTime.Now, DateTime.Now, null);
        }
        catch
        {
            return new FileMetadata(path, 0, DateTime.Now, DateTime.Now, null);
        }
    }

    private static string? TryHash(string path)
    {
        try
        {
            using var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                65536, FileOptions.SequentialScan);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static double Threshold(string name, double fallback)
        => double.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.Float,
               CultureInfo.InvariantCulture, out var v)
            ? Math.Clamp(v, 0, 1)
            : fallback;
}

/// <summary>Entrée du modèle : mêmes noms de colonnes que PeInput dans Antivirus.AI.Trainer.</summary>
public sealed class AiModelInput
{
    public float FileSizeLog { get; set; }
    public float Entropy { get; set; }
    public float SectionCount { get; set; }
    public float ImportCount { get; set; }
}

public sealed class AiModelOutput
{
    [ColumnName("PredictedLabel")] public bool PredictedLabel { get; set; }
    public float Probability { get; set; }
    public float Score { get; set; }
}

/// <summary>Métriques écrites par le Trainer dans « mlnet_model.metrics.json ».</summary>
public sealed class ModelMetrics
{
    public string? Version { get; set; }
    public DateTime? TrainedAt { get; set; }
    public string? DatasetName { get; set; }
    public int BenignCount { get; set; }
    public int MalwareCount { get; set; }
    public double Precision { get; set; }
    public double Recall { get; set; }
    public double F1 { get; set; }
    public int TruePositives { get; set; }
    public int FalsePositives { get; set; }
    public int FalseNegatives { get; set; }
    public int TrueNegatives { get; set; }
}
