using Antivirus.Core;

namespace Antivirus.Services;

public sealed record CorrelationOptions(
    int BurstCountThreshold = 5,
    int BurstWindowSeconds = 10,
    double SuspectAiThreshold = 0.60);

public sealed class CorrelationEngine : ICorrelationEngine
{
    private readonly CorrelationOptions _options;

    public CorrelationEngine(CorrelationOptions? options = null)
    {
        _options = options ?? new CorrelationOptions();
    }

    public IReadOnlyList<Incident> Evaluate(IReadOnlyList<SecurityEvent> recentEvents)
    {
        ArgumentNullException.ThrowIfNull(recentEvents);
        if (recentEvents.Count == 0)
        {
            return Array.Empty<Incident>();
        }

        var incidents = new List<Incident>();
        var ordered = recentEvents.OrderBy(e => e.Date).ToList();

        var byFile = ordered
            .Where(e => !string.IsNullOrWhiteSpace(e.FilePath))
            .GroupBy(e => e.FilePath!, StringComparer.OrdinalIgnoreCase);

        foreach (var group in byFile)
        {
            var filePath = group.Key;
            var events = group.ToList();

            var hasSignatureHit = events.Any(e =>
                e.Source.Contains("Signature", StringComparison.OrdinalIgnoreCase) &&
                e.Severity >= ThreatLevel.Moyen);

            var hasAiHit = events.Any(e =>
                e.Source.Contains("Ai", StringComparison.OrdinalIgnoreCase) &&
                e.Severity >= ThreatLevel.Moyen);

            var hasHeuristicHit = events.Any(e =>
                e.Type.Contains("Heuristic", StringComparison.OrdinalIgnoreCase) ||
                e.Detail.Contains("heuristique", StringComparison.OrdinalIgnoreCase));

            var hasSuspectAi = events.Any(e =>
                e.Source.Contains("Ai", StringComparison.OrdinalIgnoreCase) &&
                (e.Severity >= ThreatLevel.Eleve || HasHighScoreInDetail(e.Detail, _options.SuspectAiThreshold)));

            var hasRestoreCritical = events.Any(e =>
                e.Severity == ThreatLevel.Critique &&
                (e.Type.Contains("Restore", StringComparison.OrdinalIgnoreCase) ||
                 e.Detail.Contains("restaur", StringComparison.OrdinalIgnoreCase)));

            if (hasSignatureHit && hasAiHit)
            {
                incidents.Add(new Incident(
                    Guid.NewGuid(),
                    "R1 — Menace confirmée (Signatures + IA)",
                    ThreatLevel.Critique,
                    IncidentState.Ouvert,
                    events.Max(e => e.Date),
                    filePath,
                    events,
                    new[]
                    {
                        new Evidence("R1", 1.0, "Le fichier a été signalé à la fois par le moteur de signatures et par l'IA.")
                    },
                    null));
            }
            else if (hasSuspectAi && hasHeuristicHit)
            {
                incidents.Add(new Incident(
                    Guid.NewGuid(),
                    "R2 — Exécutable suspect (IA + Heuristique)",
                    ThreatLevel.Eleve,
                    IncidentState.Ouvert,
                    events.Max(e => e.Date),
                    filePath,
                    events,
                    new[]
                    {
                        new Evidence("R2", 0.8, "Score IA suspect combiné à au moins une règle heuristique sur le même fichier.")
                    },
                    null));
            }

            if (hasRestoreCritical)
            {
                incidents.Add(new Incident(
                    Guid.NewGuid(),
                    "R4 — Restauration risquée d'un élément critique",
                    ThreatLevel.Moyen,
                    IncidentState.Ouvert,
                    events.Max(e => e.Date),
                    filePath,
                    events,
                    new[]
                    {
                        new Evidence("R4", 0.6, "Restauration demandée pour un fichier associé à une alerte critique.")
                    },
                    null));
            }
        }

        var modifiedEvents = ordered
            .Where(e =>
                e.Type.Contains("File", StringComparison.OrdinalIgnoreCase) ||
                e.Type.Contains("Modify", StringComparison.OrdinalIgnoreCase) ||
                e.Type.Contains("Create", StringComparison.OrdinalIgnoreCase) ||
                e.Source.Contains("Protection", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var window = TimeSpan.FromSeconds(Math.Max(1, _options.BurstWindowSeconds));
        for (var i = 0; i < modifiedEvents.Count; i++)
        {
            var start = modifiedEvents[i].Date;
            var burst = modifiedEvents
                .Skip(i)
                .TakeWhile(e => e.Date - start <= window)
                .ToList();

            if (burst.Count >= _options.BurstCountThreshold)
            {
                incidents.Add(new Incident(
                    Guid.NewGuid(),
                    "R3 — Rafale de modifications de fichiers",
                    ThreatLevel.Eleve,
                    IncidentState.Ouvert,
                    burst.Max(e => e.Date),
                    burst.Last().FilePath,
                    burst,
                    new[]
                    {
                        new Evidence("R3", 0.85, $"{burst.Count} événements fichier détectés en moins de {_options.BurstWindowSeconds}s.")
                    },
                    null));
                break;
            }
        }

        return incidents;
    }

    private static bool HasHighScoreInDetail(string detail, double threshold)
    {
        if (string.IsNullOrWhiteSpace(detail))
        {
            return false;
        }

        var parts = detail.Split(new[] { ' ', ':', '=', ';', ',', '(', ')', '%' }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            if (double.TryParse(part.Replace(',', '.'), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out var val))
            {
                var normalized = val > 1.0 && val <= 100.0 ? val / 100.0 : val;
                if (normalized >= threshold && normalized <= 1.0)
                {
                    return true;
                }
            }
        }

        return false;
    }
}
