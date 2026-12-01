using System.Runtime.CompilerServices;
using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class ScanOrchestratorTests
{
    [Fact]
    public async Task ScanFileAsync_ShouldMergeSignatureAndAiResults()
    {
        var sink = new SecurityEventCollector();
        var sig = new FakeSignatureEngine(path => new ScanResult(
            new FileMetadata(path, 128, DateTime.UtcNow, DateTime.UtcNow, "HASH"),
            0.90,
            ThreatLevel.Critique,
            new[] { new Evidence("EICAR", 0.90, "Signature EICAR détectée") }));

        var ai = new FakeAiEngine(path => new ScanResult(
            new FileMetadata(path, 128, DateTime.UtcNow, DateTime.UtcNow, "HASH"),
            0.80,
            ThreatLevel.Eleve,
            new[] { new Evidence("Entropie", 0.80, "Entropie élevée") }));

        var orchestrator = new ScanOrchestrator(sig, ai, sink);
        var result = await orchestrator.ScanFileAsync(@"C:\Tests\eicar.com.txt");

        Assert.False(result.IsDegraded);
        Assert.Equal(ThreatLevel.Critique, result.Level);
        Assert.Equal(2, result.Evidence.Count);
        Assert.Single(sink.GetRecentEvents());
    }

    [Fact]
    public async Task ScanFileAsync_WhenAiEngineThrows_ShouldContinueInDegradedMode()
    {
        var sink = new SecurityEventCollector();
        var sig = new FakeSignatureEngine(path => new ScanResult(
            new FileMetadata(path, 64, DateTime.UtcNow, DateTime.UtcNow, "HASH"),
            0.10,
            ThreatLevel.Faible,
            Array.Empty<Evidence>()));

        var failingAi = new FakeAiEngine(_ => throw new InvalidOperationException("Modèle ML.NET non chargé"));

        var orchestrator = new ScanOrchestrator(sig, failingAi, sink);
        var result = await orchestrator.ScanFileAsync(@"C:\Tests\clean.exe");

        Assert.True(result.IsDegraded);
        Assert.Equal(ThreatLevel.Faible, result.Level);
        Assert.Contains(result.Evidence, e => e.Name == "MoteurIaIndisponible");
        Assert.Contains(sink.GetRecentEvents(), e => e.Type == "EngineError");
    }

    [Fact]
    public async Task RunScanAsync_OnCustomFolder_ShouldScanAllFilesAndReportSummary()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"av-scan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cleanFile = Path.Combine(tempDir, "notes.txt");
            var eicarFile = Path.Combine(tempDir, "eicar.com.txt");
            await File.WriteAllTextAsync(cleanFile, "document normal");
            await File.WriteAllTextAsync(eicarFile, "X5O!P%@AP[4\\PZX54(P^)7CC)7}-STANDARD-ANTIVIRUS-TEST-FILE!+H*");

            var sink = new SecurityEventCollector();
            var sig = new FakeSignatureEngine(path =>
            {
                var isEicar = Path.GetFileName(path).Contains("eicar", StringComparison.OrdinalIgnoreCase);
                return new ScanResult(
                    new FileMetadata(path, 68, DateTime.UtcNow, DateTime.UtcNow, null),
                    isEicar ? 1.0 : 0.05,
                    isEicar ? ThreatLevel.Critique : ThreatLevel.Faible,
                    isEicar ? new[] { new Evidence("EICAR", 1.0, "Fichier test EICAR") } : Array.Empty<Evidence>());
            });

            var orchestrator = new ScanOrchestrator(sig, null, sink);
            var summary = await orchestrator.RunScanAsync(ScanType.Personnalisee, tempDir);

            Assert.Equal(2, summary.FilesScanned);
            Assert.Equal(1, summary.Threats);
            Assert.True(summary.IsDegraded);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class FakeSignatureEngine : ISignatureEngine
    {
        private readonly Func<string, ScanResult> _scan;
        public FakeSignatureEngine(Func<string, ScanResult> scan) => _scan = scan;
        public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default) => Task.FromResult(_scan(path));
        public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class FakeAiEngine : IAiEngine
    {
        private readonly Func<string, ScanResult> _scan;
        public FakeAiEngine(Func<string, ScanResult> scan) => _scan = scan;
        public AiModelInfo GetModelInfo() => new("LightGBM", "1.0", true, true, DateTime.UtcNow, "Test", 100, 100, 0.95, 0.94, 0.945, 94, 5, 6, 95);
        public Task<AiPrediction?> PredictAsync(string path, CancellationToken ct = default) => Task.FromResult<AiPrediction?>(null);
        public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default) => Task.FromResult(_scan(path));
        public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }
}
