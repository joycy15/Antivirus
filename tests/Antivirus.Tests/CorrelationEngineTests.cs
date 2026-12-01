using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class CorrelationEngineTests
{
    [Fact]
    public void Evaluate_RuleR1_ShouldCreateCriticalIncidentWhenSignatureAndAiMatchSameFile()
    {
        var now = DateTime.UtcNow;
        var path = @"C:\Tests\sample.exe";
        var events = new[]
        {
            new SecurityEvent(now, "Antivirus.Signatures", "Detection", ThreatLevel.Eleve, path, "Hash connu"),
            new SecurityEvent(now.AddSeconds(1), "Antivirus.AI", "Prediction", ThreatLevel.Eleve, path, "Probabilité 0.94")
        };

        var engine = new CorrelationEngine();
        var incidents = engine.Evaluate(events);

        Assert.Single(incidents);
        Assert.Equal(ThreatLevel.Critique, incidents[0].Severity);
        Assert.Contains("R1", incidents[0].Title);
    }

    [Fact]
    public void Evaluate_RuleR3_ShouldDetectRapidFileBurst()
    {
        var baseTime = DateTime.UtcNow;
        var events = Enumerable.Range(0, 5)
            .Select(i => new SecurityEvent(
                baseTime.AddSeconds(i),
                "Antivirus.Protection",
                "FileModified",
                ThreatLevel.Moyen,
                $@"C:\Tests\doc_{i}.txt",
                "Modification rapide"))
            .ToArray();

        var engine = new CorrelationEngine(new CorrelationOptions(BurstCountThreshold: 5, BurstWindowSeconds: 10));
        var incidents = engine.Evaluate(events);

        Assert.Single(incidents);
        Assert.Equal(ThreatLevel.Eleve, incidents[0].Severity);
        Assert.Contains("R3", incidents[0].Title);
    }
}
