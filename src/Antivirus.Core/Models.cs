namespace Antivirus.Core;

// ⚠ VERSION TEMPORAIRE de Antivirus.Core, écrite d'après la section 6 du cahier des charges.
// Remplace ce projet par le vrai Core validé par les 5 membres, puis adapte les noms si besoin.

public enum ThreatLevel { Faible, Moyen, Eleve, Critique }
public enum IncidentState { Ouvert, EnCoursAnalyse, Clos }
public enum AiClass { Benin, Suspect, Malveillant }
public enum ScanType { Rapide, Complete, Personnalisee }

public record Evidence(string Name, double Weight, string Explanation);
public record FileMetadata(string Path, long Size, DateTime CreatedAt, DateTime ModifiedAt, string? Sha256);

public record ScanResult(
    FileMetadata File, double Score, ThreatLevel Level,
    IReadOnlyList<Evidence> Evidence, bool IsDegraded = false, bool NotApplicable = false);

public record AiFeature(string Name, double Influence);
public record AiPrediction(double Probability, AiClass Class, IReadOnlyList<AiFeature> TopFeatures);

public record AiModelInfo(
    string Name, string Version, bool IsLoaded, bool HashVerified, DateTime TrainedAt,
    string DatasetName, int BenignCount, int MalwareCount,
    double Precision, double Recall, double F1,
    int TruePositives, int FalsePositives, int FalseNegatives, int TrueNegatives);

public record SecurityEvent(DateTime Date, string Source, string Type, ThreatLevel Severity, string? FilePath, string Detail);

public record Incident(
    Guid Id, string Title, ThreatLevel Severity, IncidentState State, DateTime CreatedAt,
    string? FilePath, IReadOnlyList<SecurityEvent> Timeline, IReadOnlyList<Evidence> Evidence, string? Note);

public record ThreatAlert(Guid Id, string FilePath, ThreatLevel Level, string Detail, DateTime DetectedAt, bool IsQuarantined);
public record QuarantineItem(Guid Id, string OriginalPath, string Sha256, DateTime QuarantinedAt, ThreatLevel Level);

public record ScanProgress(int FilesScanned, int Threats, string CurrentFile, double Percent);
public record ScanSummary(
    ScanType Type, string? Scope, DateTime StartedAt, int FilesScanned, int Threats,
    TimeSpan Duration, IReadOnlyList<ScanResult> Detections, bool IsDegraded);
public record ScanRecord(DateTime StartedAt, ScanType Type, string? Scope, int FilesScanned, int Threats, TimeSpan Duration, string Status);

public record HistoryStats(int TotalFilesScanned, int ThreatsDetected, int PendingThreats, DateTime? LastScanAt, ScanType? LastScanType);
public record EngineActivity(IReadOnlyList<int> SignatureCounts, IReadOnlyList<int> AiCounts, int SignatureMatches, int AiFlagged);
