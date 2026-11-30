using Antivirus.Core.Models;

namespace Antivirus.Signatures.Database;

/// <summary>Une signature connue : l'empreinte SHA-256 d'un fichier malveillant.</summary>
public sealed class SignatureEntry
{
    public int Id { get; set; }

    /// <summary>SHA-256 en hexadécimal minuscule (64 caractères), unique.</summary>
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>Nom de la menace (ex. « EICAR-Test-File »).</summary>
    public string Name { get; set; } = string.Empty;

    public ThreatLevel Level { get; set; } = ThreatLevel.Critique;

    /// <summary>Origine de la signature (ex. « built-in », « import »).</summary>
    public string Source { get; set; } = "import";

    public DateTime AddedUtc { get; set; } = DateTime.UtcNow;
}
