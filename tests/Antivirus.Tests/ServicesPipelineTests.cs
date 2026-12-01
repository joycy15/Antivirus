using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class ServicesPipelineTests
{
    [Fact]
    public async Task SignatureUpdateService_ShouldImportValidFeedAndRejectInvalidJson()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"av-upd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var feedPath = Path.Combine(tempDir, "feed.json");
            var targetPath = Path.Combine(tempDir, "signatures.json");
            var sink = new SecurityEventCollector();
            var updater = new SignatureUpdateService(feedPath, targetPath, sink);

            await File.WriteAllTextAsync(feedPath, """{"version":"2026.12","hashes":["abc123"]}""");
            var ok = await updater.UpdateAsync();
            Assert.True(ok);
            Assert.NotNull(updater.SignaturesDate);
            Assert.True(File.Exists(targetPath));

            await File.WriteAllTextAsync(feedPath, "{ json invalide ");
            var invalidOk = await updater.UpdateAsync();
            Assert.False(invalidOk);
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
    public async Task IncidentReportService_ShouldExportTextAndHtmlReports()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"av-rep-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var now = DateTime.UtcNow;
            var incident = new Incident(
                Guid.NewGuid(),
                "R1 — Menace confirmée",
                ThreatLevel.Critique,
                IncidentState.Ouvert,
                now,
                @"C:\Tests\eicar.com.txt",
                new[] { new SecurityEvent(now, "Antivirus.Signatures", "Detection", ThreatLevel.Critique, @"C:\Tests\eicar.com.txt", "EICAR") },
                new[] { new Evidence("EICAR", 1.0, "Signature de test standard") },
                "À isoler");

            var service = new IncidentReportService();
            var txtPath = Path.Combine(tempDir, "rapport.txt");
            var htmlPath = Path.Combine(tempDir, "rapport.html");

            await service.ExportAsync(incident, txtPath);
            await service.ExportAsync(incident, htmlPath);

            Assert.True(File.Exists(txtPath));
            Assert.Contains("RAPPORT D'INCIDENT MINISOC", await File.ReadAllTextAsync(txtPath));
            Assert.True(File.Exists(htmlPath));
            Assert.Contains("<!DOCTYPE html>", await File.ReadAllTextAsync(htmlPath));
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
    public async Task Container_ShouldCorrelateEventsAndPersistIncidentAutomatically()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"av-soc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var container = new AntivirusServicesContainer(dataDirectory: tempDir);
            var now = DateTime.UtcNow;
            var target = @"C:\Tests\suspect.exe";

            container.EventCollector.Emit(new SecurityEvent(now, "Antivirus.Signatures", "Detection", ThreatLevel.Eleve, target, "Hash suspect"));
            container.EventCollector.Emit(new SecurityEvent(now.AddSeconds(1), "Antivirus.AI", "Prediction", ThreatLevel.Eleve, target, "Score 0.92"));

            await Task.Delay(150);
            var incidents = await container.IncidentStore.GetAllAsync();

            Assert.NotEmpty(incidents);
            Assert.Equal(ThreatLevel.Critique, incidents[0].Severity);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
