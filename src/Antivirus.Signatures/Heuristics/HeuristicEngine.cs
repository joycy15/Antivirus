using System.Globalization;
using System.Text;
using Antivirus.Core;
using Antivirus.Signatures.Engine;
using Antivirus.Signatures.Hashing;

namespace Antivirus.Signatures.Heuristics;

/// <summary>
/// Détection heuristique : cherche des indices suspects (double extension, exécutable déguisé,
/// entropie élevée, chaînes typiques de logiciels malveillants). Chaque indice est une
/// <see cref="Evidence"/> pondérée : le score est la somme des poids (plafonnée à 1).
/// Une heuristique est une estimation, pas une preuve : le niveau est plafonné à « Élevé »,
/// seule une signature connue peut produire « Critique ».
/// </summary>
public sealed class HeuristicEngine : ISignatureEngine
{
    public const string Name = "Heuristique";

    /// <summary>On n'analyse que les premiers 2 Mo : suffisant pour les indices et borné en mémoire.</summary>
    private const int SampleSize = 2 * 1024 * 1024;

    private static readonly HashSet<string> ExecutableExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".scr", ".com", ".sys", ".ocx" };

    private static readonly HashSet<string> ScriptExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".ps1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".wsf" };

    private static readonly HashSet<string> DecoyExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".zip" };

    private static readonly string[] InjectionApis =
        { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread" };

    private static readonly string[] DownloaderMarkers =
        { "URLDownloadToFile", "DownloadString", "DownloadFile", "Invoke-WebRequest" };

    private static readonly string[] RansomwareMarkers =
        { "vssadmin delete shadows", "bcdedit /set", "wbadmin delete", "cipher /w" };

    private static readonly string[] EncodedScriptMarkers =
        { "-encodedcommand", "frombase64string", "-enc " };

    private readonly Sha256FileHasher _hasher;
    private readonly ISecurityEventSink? _eventSink;

    public HeuristicEngine(Sha256FileHasher hasher, ISecurityEventSink? eventSink = null)
    {
        _hasher = hasher ?? throw new ArgumentNullException(nameof(hasher));
        _eventSink = eventSink;
    }

    public IAsyncEnumerable<ScanResult> ScanFolderAsync(string folder, CancellationToken cancellationToken = default)
        => ScanSupport.ScanFolderAsync(this, folder, cancellationToken);

    public async Task<ScanResult> ScanFileAsync(string filePath, CancellationToken cancellationToken = default)
    {
        byte[] sample;
        string sha256;
        try
        {
            sample = await ReadSampleAsync(filePath, cancellationToken);
            sha256 = await _hasher.ComputeHashAsync(filePath, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return ScanSupport.Degraded(filePath, ex.Message);
        }

        var evidences = Analyze(filePath, sample);
        double score = Math.Min(1.0, evidences.Sum(e => e.Weight));
        ThreatLevel level = LevelFromScore(score);

        if (level >= ThreatLevel.Moyen)
        {
            _eventSink?.Emit(new SecurityEvent(
                DateTime.UtcNow, Name, "HeuristicMatch", level, filePath,
                $"Score {score.ToString("0.00", CultureInfo.InvariantCulture)} : " +
                string.Join(", ", evidences.Select(e => e.Name))));
        }

        return new ScanResult(ScanSupport.BuildMetadata(filePath, sha256), score, level, evidences);
    }

    /// <summary>Applique les règles et renvoie la liste des indices trouvés (testable sans disque).</summary>
    internal static List<Evidence> Analyze(string filePath, byte[] sample)
    {
        var evidences = new List<Evidence>();
        string fileName = Path.GetFileName(filePath);
        string extension = Path.GetExtension(filePath);
        bool isExecutable = ExecutableExtensions.Contains(extension);
        bool isScript = ScriptExtensions.Contains(extension);
        bool hasMzHeader = sample.Length >= 2 && sample[0] == (byte)'M' && sample[1] == (byte)'Z';

        // Règle 1 : double extension (ex. facture.pdf.exe).
        string withoutLast = Path.GetFileNameWithoutExtension(fileName);
        if ((isExecutable || isScript) && DecoyExtensions.Contains(Path.GetExtension(withoutLast)))
        {
            evidences.Add(new Evidence("Double extension", 0.35,
                $"Le nom « {fileName} » imite un document mais se termine par une extension exécutable."));
        }

        // Règle 2 : exécutable déguisé (en-tête MZ dans un fichier qui n'a pas une extension exécutable).
        if (hasMzHeader && !isExecutable)
        {
            evidences.Add(new Evidence("Exécutable déguisé", 0.45,
                $"Le fichier commence par l'en-tête d'un programme Windows (MZ) alors que son extension est « {extension} »."));
        }

        // Règle 3 : exécutable ou script placé dans un dossier souvent utilisé par les malwares.
        if ((isExecutable || isScript) && IsInRiskyFolder(filePath))
        {
            evidences.Add(new Evidence("Emplacement à risque", 0.15,
                "Programme ou script situé dans un dossier temporaire, de téléchargement ou de données utilisateur."));
        }

        // Règle 4 : entropie élevée sur un exécutable (contenu compressé ou chiffré).
        if (isExecutable)
        {
            double entropy = EntropyCalculator.Compute(sample);
            if (entropy > 7.2)
            {
                evidences.Add(new Evidence("Entropie élevée", 0.25,
                    $"Entropie de {entropy.ToString("0.00", CultureInfo.InvariantCulture)}/8 : contenu probablement compressé ou chiffré (packer)."));
            }
        }

        // Règles 5 à 8 : chaînes caractéristiques.
        string text = Encoding.Latin1.GetString(sample);

        var injection = InjectionApis.Where(a => Contains(text, a)).ToList();
        if (injection.Count >= 2)
        {
            evidences.Add(new Evidence("Appels d'injection de code", 0.30,
                $"Références à plusieurs fonctions d'injection : {string.Join(", ", injection)}."));
        }

        string? downloader = DownloaderMarkers.FirstOrDefault(m => Contains(text, m));
        if (downloader is not null)
        {
            evidences.Add(new Evidence("Téléchargement de fichier", 0.20,
                $"Référence à « {downloader} », utilisée pour télécharger du code depuis Internet."));
        }

        string? ransomware = RansomwareMarkers.FirstOrDefault(m => Contains(text, m));
        if (ransomware is not null)
        {
            evidences.Add(new Evidence("Commande de sabotage", 0.40,
                $"Contient « {ransomware} », commande typique de suppression des sauvegardes (rançongiciel)."));
        }

        string? encoded = EncodedScriptMarkers.FirstOrDefault(m => Contains(text, m));
        if (encoded is not null)
        {
            evidences.Add(new Evidence("Script encodé", 0.30,
                $"Contient « {encoded.Trim()} » : commande masquée en Base64, souvent utilisée pour cacher du code."));
        }

        return evidences;
    }

    private static ThreatLevel LevelFromScore(double score)
    {
        ThreatLevel level = score switch
        {
            < 0.25 => ThreatLevel.Faible,
            < 0.50 => ThreatLevel.Moyen,
            _ => ThreatLevel.Eleve
        };

        // Plafond : une heuristique n'est jamais une preuve.
        return level > ThreatLevel.Eleve ? ThreatLevel.Eleve : level;
    }

    private static bool Contains(string text, string marker) =>
        text.Contains(marker, StringComparison.OrdinalIgnoreCase);

    private static bool IsInRiskyFolder(string filePath)
    {
        string normalized = filePath.Replace('/', '\\');
        return normalized.Contains("\\temp\\", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("\\downloads\\", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("\\appdata\\", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<byte[]> ReadSampleAsync(string filePath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("Fichier introuvable.", filePath);
        }

        await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 81920,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] buffer = new byte[(int)Math.Min(stream.Length, SampleSize)];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total == buffer.Length ? buffer : buffer[..total];
    }
}
