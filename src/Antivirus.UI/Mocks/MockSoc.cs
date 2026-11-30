using System.Collections.Concurrent;
using Antivirus.Core;

namespace Antivirus.UI.Mocks;

public sealed class MockSecurityEventSink : ISecurityEventSink
{
    public ConcurrentQueue<SecurityEvent> Events { get; } = new();
    public void Emit(SecurityEvent securityEvent) => Events.Enqueue(securityEvent);
}

public sealed class MockCorrelationEngine : ICorrelationEngine
{
    public IReadOnlyList<Incident> Evaluate(IReadOnlyList<SecurityEvent> recentEvents) => Array.Empty<Incident>();
}

public sealed class MockIncidentStore : IIncidentStore
{
    private readonly List<Incident> _incidents = MockData.Incidents();
    public event EventHandler? Changed;

    public Task<IReadOnlyList<Incident>> GetAllAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<Incident>>(_incidents.ToList());

    public Task<Incident?> UpdateStateAsync(Guid id, IncidentState state, string? note, CancellationToken ct = default)
    {
        var i = _incidents.FindIndex(x => x.Id == id);
        if (i < 0) return Task.FromResult<Incident?>(null);
        _incidents[i] = _incidents[i] with { State = state, Note = note ?? _incidents[i].Note };
        Changed?.Invoke(this, EventArgs.Empty);
        return Task.FromResult<Incident?>(_incidents[i]);
    }
}
