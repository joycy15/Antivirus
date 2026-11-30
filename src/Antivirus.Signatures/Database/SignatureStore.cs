using Antivirus.Core.Models;
using Microsoft.EntityFrameworkCore;

namespace Antivirus.Signatures.Database;

/// <summary>
/// Accès à la base SQLite des signatures : création, signature EICAR intégrée, import, recherche.
/// Chaque opération ouvre son propre contexte : le store peut être utilisé depuis plusieurs tâches.
/// </summary>
public sealed class SignatureStore
{
    /// <summary>SHA-256 du fichier de test EICAR standard (68 octets, sans saut de ligne final).</summary>
    public const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private readonly DbContextOptions<SignatureDbContext> _options;

    public SignatureStore(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _options = new DbContextOptionsBuilder<SignatureDbContext>()
            .UseSqlite($"Data Source={databasePath}")
            .Options;
    }

    private SignatureDbContext CreateContext() => new(_options);

    /// <summary>Crée la base si besoin et y ajoute la signature EICAR.</summary>
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using var db = CreateContext();
        await db.Database.EnsureCreatedAsync(cancellationToken);

        bool hasEicar = await db.Signatures.AnyAsync(s => s.Sha256 == EicarSha256, cancellationToken);
        if (!hasEicar)
        {
            db.Signatures.Add(new SignatureEntry
            {
                Sha256 = EicarSha256,
                Name = "EICAR-Test-File",
                Level = ThreatLevel.Critique,
                Source = "built-in"
            });
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    /// <summary>Cherche une signature par SHA-256 (insensible à la casse). Renvoie null si inconnue.</summary>
    public async Task<SignatureEntry?> FindAsync(string sha256, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sha256);
        string normalized = sha256.Trim().ToLowerInvariant();

        await using var db = CreateContext();
        return await db.Signatures.AsNoTracking()
            .FirstOrDefaultAsync(s => s.Sha256 == normalized, cancellationToken);
    }

    /// <summary>Nombre total de signatures en base.</summary>
    public async Task<int> CountAsync(CancellationToken cancellationToken = default)
    {
        await using var db = CreateContext();
        return await db.Signatures.CountAsync(cancellationToken);
    }

    /// <summary>
    /// Importe des lignes au format <c>sha256;nom;niveau</c> (le niveau est facultatif : Critique par défaut).
    /// Les lignes vides, commentées (#), invalides ou déjà connues sont ignorées.
    /// Renvoie le nombre de signatures réellement ajoutées.
    /// </summary>
    public async Task<int> ImportAsync(IEnumerable<string> lines, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lines);

        await using var db = CreateContext();
        var known = (await db.Signatures.Select(s => s.Sha256).ToListAsync(cancellationToken)).ToHashSet();
        int added = 0;

        foreach (string rawLine in lines)
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split(';');
            string hash = parts[0].Trim().ToLowerInvariant();
            if (!IsValidSha256(hash) || known.Contains(hash))
            {
                continue;
            }

            string name = parts.Length > 1 && !string.IsNullOrWhiteSpace(parts[1])
                ? parts[1].Trim()
                : "Signature importée";

            ThreatLevel level = ThreatLevel.Critique;
            if (parts.Length > 2 && Enum.TryParse(parts[2].Trim(), ignoreCase: true, out ThreatLevel parsed))
            {
                level = parsed;
            }

            db.Signatures.Add(new SignatureEntry { Sha256 = hash, Name = name, Level = level, Source = "import" });
            known.Add(hash);
            added++;
        }

        await db.SaveChangesAsync(cancellationToken);
        return added;
    }

    /// <summary>Importe un fichier texte de signatures (voir <see cref="ImportAsync"/>).</summary>
    public async Task<int> ImportFileAsync(string filePath, CancellationToken cancellationToken = default)
    {
        string[] lines = await File.ReadAllLinesAsync(filePath, cancellationToken);
        return await ImportAsync(lines, cancellationToken);
    }

    private static bool IsValidSha256(string value) =>
        value.Length == 64 && value.All(Uri.IsHexDigit);
}
