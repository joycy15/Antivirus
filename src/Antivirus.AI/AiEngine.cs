using Antivirus.Core;

namespace Antivirus.AI;

public class AiEngine : IAiEngine
{
    private readonly ISecurityEventSink _sink;

    public AiEngine(ISecurityEventSink sink)
    {
        _sink = sink;
    }

    public AiModelInfo GetModelInfo()
    {
        return new AiModelInfo(
            Name: "ai_model",
            Version: "0.1.0-heuristique",
            IsLoaded: true,
            HashVerified: false,
            TrainedAt: DateTime.Now,
            DatasetName: "PE-synth-v1",
            BenignCount: 0,
            MalwareCount: 0,
            Precision: 0,
            Recall: 0,
            F1: 0,
            TruePositives: 0,
            FalsePositives: 0,
            FalseNegatives: 0,
            TrueNegatives: 0
        );
    }

    public Task<AiPrediction?> PredictAsync(string path, CancellationToken ct = default)
    {
        if (!PeFeatureExtractor.TryExtract(path, out var f))
            return Task.FromResult<AiPrediction?>(null);

        double wEntropy = Math.Clamp((f.Entropy - 6.5) * 0.35, 0, 0.5);
        double wSections = Math.Clamp((f.SectionCount - 4) * 0.05, 0, 0.2);
        double wSize = Math.Clamp((f.FileSizeLog - 5) * 0.05, 0, 0.15);

        double score = Math.Clamp(0.05 + wEntropy + wSections + wSize, 0, 1);

        var feats = new List<AiFeature>
        {
            new AiFeature("Entropie", wEntropy),
            new AiFeature("NombreSections", wSections),
            new AiFeature("TailleLog", wSize)
        };

        var classe = score >= 0.7 ? AiClass.Malveillant
                   : score >= 0.4 ? AiClass.Suspect
                   : AiClass.Benin;

        return Task.FromResult<AiPrediction?>(new AiPrediction(score, classe, feats));
    }

    public async Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
    {
        string? sha = null;
        long size = 0;
        DateTime created = DateTime.Now;
        DateTime modified = DateTime.Now;
        try
        {
            var fi = new FileInfo(path);
            size = fi.Length;
            created = fi.CreationTime;
            modified = fi.LastWriteTime;
            // SHA-256 simple pour FileMetadata
            using var sha256 = System.Security.Cryptography.SHA256.Create();
            using var stream = File.OpenRead(path);
            sha = Convert.ToHexString(sha256.ComputeHash(stream));
        }
        catch { }

        var meta = new FileMetadata(path, size, created, modified, sha);
        var pred = await PredictAsync(path, ct);

        if (pred is null)
        {
            return new ScanResult(
                File: meta,
                Score: 0,
                Level: ThreatLevel.Faible,
                Evidence: Array.Empty<Evidence>(),
                IsDegraded: false,
                NotApplicable: true
            );
        }

        var level = pred.Class switch
        {
            AiClass.Malveillant => ThreatLevel.Critique,
            AiClass.Suspect => ThreatLevel.Eleve,
            _ => ThreatLevel.Faible
        };

        var evidences = pred.TopFeatures.Select(f =>
            new Evidence($"IA:{f.Name}", f.Influence, $"La caractéristique {f.Name} a influencé le score de {f.Influence:F2}")).ToList();

        _sink.Emit(new SecurityEvent(
            Date: DateTime.Now,
            Source: "Antivirus.AI",
            Type: "AiPrediction",
            Severity: level,
            FilePath: path,
            Detail: $"IA score={pred.Probability:F2} classe={pred.Class}"
        ));

        return new ScanResult(
            File: meta,
            Score: pred.Probability,
            Level: level,
            Evidence: evidences,
            IsDegraded: false,
            NotApplicable: false
        );
    }

    public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        if (!Directory.Exists(folder)) yield break;
        foreach (var file in Directory.EnumerateFiles(folder, "*.exe", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            yield return await ScanFileAsync(file, ct);
        }
    }
}