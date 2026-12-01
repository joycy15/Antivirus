namespace Antivirus.Core.Models;

public sealed record QuarantineItem(
    Guid Id,
    string OriginalPath,
    string EncryptedFilePath,
    DateTimeOffset QuarantinedAt,
    long OriginalSize,
    string Sha256,
    ThreatLevel Severity,
    string? DetectionReason);
