using Antivirus.Core.Models;

namespace Antivirus.Core.Interfaces;

public interface IQuarantineManager
{
    Task<QuarantineItem> QuarantineAsync(string filePath, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken cancellationToken = default);
    Task RestoreAsync(Guid id, string? destinationPath = null, bool overwrite = false, CancellationToken cancellationToken = default);
    Task DeleteAsync(Guid id, CancellationToken cancellationToken = default);
}
