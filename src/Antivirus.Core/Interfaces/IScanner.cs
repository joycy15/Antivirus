using Antivirus.Core.Models;

namespace Antivirus.Core.Interfaces;

/// <summary>Contrat neutre de scan utilisé par les modules autonomes et leurs mocks.</summary>
public interface IScanner
{
    Task<ScanResult> ScanAsync(string filePath, CancellationToken cancellationToken = default);
    IAsyncEnumerable<ScanResult> ScanDirectoryAsync(string directoryPath, CancellationToken cancellationToken = default);
}
