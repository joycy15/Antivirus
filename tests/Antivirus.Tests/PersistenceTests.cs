using Antivirus.Core;
using Antivirus.Services;

namespace Antivirus.Tests;

public sealed class PersistenceTests
{
    [Fact]
    public async Task IncidentStore_ShouldPersistIncidentAndStateAcrossInstances()
    {
        var file = Path.Combine(Path.GetTempPath(), $"incidents-{Guid.NewGuid():N}.json");
        try
        {
            var incidentId = Guid.NewGuid();
            var incident = new Incident(
                incidentId,
                "R1 — Menace confirmée",
                ThreatLevel.Critique,
                IncidentState.Ouvert,
                DateTime.UtcNow,
                @"C:\Tests\sample.exe",
                Array.Empty<SecurityEvent>(),
                new[] { new Evidence("R1", 1.0, "Signature + IA") },
                null);

            var store1 = new IncidentStore(file);
            await store1.AddRangeAsync(new[] { incident });
            await store1.UpdateStateAsync(incidentId, IncidentState.EnCoursAnalyse, "Investigation en cours");

            var store2 = new IncidentStore(file);
            var all = await store2.GetAllAsync();

            Assert.Single(all);
            Assert.Equal(IncidentState.EnCoursAnalyse, all[0].State);
            Assert.Equal("Investigation en cours", all[0].Note);
        }
        finally
        {
            if (File.Exists(file))
            {
                File.Delete(file);
            }
        }
    }

    [Fact]
    public async Task ScanHistoryStore_ShouldPersistScanRecordsAndStats()
    {
        var file = Path.Combine(Path.GetTempPath(), $"history-{Guid.NewGuid():N}.json");
        try
        {
            var store1 = new ScanHistoryStore(file);
            await store1.RecordAsync(new ScanRecord(
                DateTime.UtcNow,
                ScanType.Rapide,
                "Downloads",
                120,
                2,
                TimeSpan.FromSeconds(3),
                "Terminée"));

            var store2 = new ScanHistoryStore(file);
            var scans = await store2.GetScansAsync(10);
            var stats = await store2.GetStatsAsync();

            Assert.Single(scans);
            Assert.Equal(120, stats.TotalFilesScanned);
            Assert.Equal(ScanType.Rapide, stats.LastScanType);
        }
        finally
        {
            if (File.Exists(file))
            {
                File.Delete(file);
            }
        }
    }
}
