namespace Antivirus.Core.Models;

public sealed record ThreatAlert(Guid Id, DateTimeOffset OccurredAt, ScanResult Result, string Message);
