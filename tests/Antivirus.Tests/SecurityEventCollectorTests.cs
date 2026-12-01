using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class SecurityEventCollectorTests
{
[Fact]
public void Emit_ShouldStoreEventNotifySubscriberAndWriteJsonLine()
{
    var tempJson = Path.Combine(Path.GetTempPath(), $"minisoc-events-{Guid.NewGuid():N}.jsonl");
    try
    {
        var collector = new SecurityEventCollector(tempJson);
        SecurityEvent? received = null;
        collector.EventEmitted += (_, ev) => received = ev;

        var evToEmit = new SecurityEvent(
            DateTime.UtcNow,
            "Antivirus.Signatures",
            "Detection",
            ThreatLevel.Critique,
            @"C:\Tests\eicar.com.txt",
            "Signature EICAR détectée");

        collector.Emit(evToEmit);

        Assert.NotNull(received);
        Assert.Equal("Antivirus.Signatures", received!.Source);
        Assert.Single(collector.GetRecentEvents());
        Assert.True(File.Exists(tempJson));
        Assert.Single(File.ReadAllLines(tempJson));
    }
    finally
    {
        if (File.Exists(tempJson))
        {
            File.Delete(tempJson);
        }
    }
}
}
