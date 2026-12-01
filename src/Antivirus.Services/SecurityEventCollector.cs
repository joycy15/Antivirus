using System.Collections.Concurrent;
using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.Services;

public sealed class SecurityEventCollector : ISecurityEventSink
{
private readonly ConcurrentQueue<SecurityEvent> _events = new();
private readonly string? _jsonLinesPath;
private readonly object _fileLock = new();

public event EventHandler<SecurityEvent>? EventEmitted;

public SecurityEventCollector(string? jsonLinesPath = null)
{
    _jsonLinesPath = jsonLinesPath;
}

public IReadOnlyList<SecurityEvent> GetRecentEvents(int maxCount = 500)
{
    return _events.Reverse().Take(Math.Max(0, maxCount)).Reverse().ToList();
}

public void Emit(SecurityEvent securityEvent)
{
    ArgumentNullException.ThrowIfNull(securityEvent);
    _events.Enqueue(securityEvent);

    if (!string.IsNullOrWhiteSpace(_jsonLinesPath))
    {
        var dir = Path.GetDirectoryName(_jsonLinesPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var line = JsonSerializer.Serialize(securityEvent);
        lock (_fileLock)
        {
            File.AppendAllText(_jsonLinesPath, line + Environment.NewLine);
        }
    }

    EventEmitted?.Invoke(this, securityEvent);
}
}
