using System.Diagnostics;
using System.Runtime.CompilerServices;
using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class PerformanceAndScaleTests
{
    [Fact]
    public async Task RunScanAsync_OnSyntheticBatch_ShouldCompleteWithinReasonableTime()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"av-perf-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            const int fileCount = 150;
            for (var i = 0; i < fileCount; i++)
            {
                var content = i % 25 == 0
                    ? "X5O!P%@AP[4\\PZX54(P^)7CC)7}-STANDARD-ANTIVIRUS-TEST-FILE!+H*"
                    : $"Fichier synthétique de test #{i} - contenu bénin";
                await File.WriteAllTextAsync(Path.Combine(tempDir, $"sample_{i:D3}.txt"), content);
            }

            var sink = new SecurityEventCollector();
            var sig = new FastSignatureEngine();
            var orchestrator = new ScanOrchestrator(sig, null, sink);

            var sw = Stopwatch.StartNew();
            var summary = await orchestrator.RunScanAsync(ScanType.Personnalisee, tempDir);
            sw.Stop();

            Assert.Equal(fileCount, summary.FilesScanned);
            Assert.Equal(6, summary.Threats);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"Analyse trop lente : {sw.Elapsed.TotalSeconds:F2}s");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void CorrelationEngine_OnEventBurst_ShouldEvaluateQuickly()
    {
        var baseTime = DateTime.UtcNow;
        var events = Enumerable.Range(0, 500)
            .Select(i => new SecurityEvent(
                baseTime.AddMilliseconds(i * 10),
                "Antivirus.Protection",
                "FileModified",
                ThreatLevel.Moyen,
                $@"C:\Tests\burst_{i}.dat",
                "Modification fichier"))
            .ToArray();

        var engine = new CorrelationEngine(new CorrelationOptions(BurstCountThreshold: 5, BurstWindowSeconds: 10));
        var sw = Stopwatch.StartNew();
        var incidents = engine.Evaluate(events);
        sw.Stop();

        Assert.NotEmpty(incidents);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Corrélation trop lente : {sw.Elapsed.TotalMilliseconds:F0}ms");
    }

    private sealed class FastSignatureEngine : ISignatureEngine
    {
        public Task<ScanResult> ScanFileAsync(string path, CancellationToken ct = default)
        {
            var isEicar = Path.GetFileName(path).EndsWith("000.txt") || Path.GetFileName(path).EndsWith("025.txt") || Path.GetFileName(path).EndsWith("050.txt") || Path.GetFileName(path).EndsWith("075.txt") || Path.GetFileName(path).EndsWith("100.txt") || Path.GetFileName(path).EndsWith("125.txt");
            var res = new ScanResult(
                new FileMetadata(path, 68, DateTime.UtcNow, DateTime.UtcNow, null),
                isEicar ? 1.0 : 0.02,
                isEicar ? ThreatLevel.Critique : ThreatLevel.Faible,
                isEicar ? new[] { new Evidence("EICAR", 1.0, "Signature EICAR") } : Array.Empty<Evidence>());
            return Task.FromResult(res);
        }

        public async IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }
}
