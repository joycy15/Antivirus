using Antivirus.Core.Models;

namespace Antivirus.Core.Interfaces;

public interface IFileMonitor : IAsyncDisposable
{
    event EventHandler<ThreatAlert>? AlertRaised;
    Task StartAsync(IEnumerable<string> folders, CancellationToken cancellationToken = default);
    Task StopAsync(CancellationToken cancellationToken = default);
}
