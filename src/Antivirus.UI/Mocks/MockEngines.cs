using System.Runtime.CompilerServices;
using Antivirus.Core;

namespace Antivirus.UI.Mocks;

public sealed class MockSignatureEngine : ISignatureEngine
{
    public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        => Task.FromResult(MockData.Result(path));

    public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [EnumeratorCancellation] CancellationToken ct = default)
    {
        foreach (var name in MockData.SampleNames)
        {
            await Task.Delay(30, ct);
            yield return MockData.Result(Path.Combine(folder, name));
        }
    }
}

public sealed class MockAiEngine : IAiEngine
{
    public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        => Task.FromResult(MockData.Result(path));

    public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [EnumeratorCancellation] CancellationToken ct = default)
    {
        foreach (var name in MockData.SampleNames)
        {
            await Task.Delay(30, ct);
            yield return MockData.Result(Path.Combine(folder, name));
        }
    }

    public Task<AiPrediction?> PredictAsync(string path, CancellationToken ct = default)
        => Task.FromResult<AiPrediction?>(new AiPrediction(0.91, AiClass.Malveillant, new[]
        {
            new AiFeature("Entropie de la section .text", 0.31),
            new AiFeature("Nombre d'imports suspects", 0.22),
            new AiFeature("Taille de l'en-tête PE", 0.09),
        }));

    // Valeurs fictives : la vraie page affichera les métriques mesurées par le Dev 2.
    public AiModelInfo GetModelInfo() => new(
        "LightGBM", "v1.0", true, true, new DateTime(2026, 11, 20),
        "DONNÉES SIMULÉES (mock) — remplacées par le vrai jeu de données du Dev 2",
        12_000, 12_000, 0.94, 0.91, 0.925, 2_184, 140, 216, 2_260);
}

public sealed class MockScanOrchestrator : IScanOrchestrator
{
    public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        => Task.FromResult(MockData.Result(path));

    public async Task<ScanSummary> RunScanAsync(ScanType type, string? folder, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
    {
        int total = type switch { ScanType.Rapide => 240, ScanType.Complete => 600, _ => 120 };
        var started = DateTime.Now;
        var detections = new List<ScanResult>();
        var root = folder ?? @"C:\Users\Etudiant\Documents";

        for (int i = 1; i <= total; i++)
        {
            ct.ThrowIfCancellationRequested();
            await Task.Delay(15, ct);
            if (i % 97 == 0) detections.Add(MockData.Detection(i));
            if (i % 5 == 0 || i == total)
                progress?.Report(new ScanProgress(i, detections.Count, Path.Combine(root, $"fichier_{i:0000}.dat"), i * 100.0 / total));
        }
        return new ScanSummary(type, folder, started, total, detections.Count, DateTime.Now - started, detections, false);
    }
}
