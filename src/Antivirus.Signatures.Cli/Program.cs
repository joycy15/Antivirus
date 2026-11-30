using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;
using Antivirus.Signatures.Database;
using Antivirus.Signatures.Engine;
using Antivirus.Signatures.Hashing;
using Antivirus.Signatures.Heuristics;

// Petit outil en ligne de commande pour démontrer le module Signatures (Dev 1).
//   scan <fichier|dossier>   analyse un fichier ou tout un dossier
//   import <fichier.txt>     importe des signatures (sha256;nom;niveau)
//   count                    affiche le nombre de signatures en base

string dbDirectory = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AntivirusAI");
Directory.CreateDirectory(dbDirectory);

var store = new SignatureStore(Path.Combine(dbDirectory, "signatures.db"));
await store.InitializeAsync();

var sink = new ConsoleEventSink();
var hasher = new Sha256FileHasher();
ISignatureEngine engine = new CompositeSignatureEngine(
    new SignatureEngine(store, hasher, sink),
    new HeuristicEngine(hasher, sink));

if (args.Length == 0)
{
    PrintUsage();
    return 1;
}

switch (args[0].ToLowerInvariant())
{
    case "count":
        Console.WriteLine($"{await store.CountAsync()} signature(s) en base.");
        return 0;

    case "import" when args.Length >= 2:
        if (!File.Exists(args[1]))
        {
            Console.WriteLine($"Fichier introuvable : {args[1]}");
            return 1;
        }

        int added = await store.ImportFileAsync(args[1]);
        Console.WriteLine($"{added} signature(s) ajoutée(s). Total : {await store.CountAsync()}.");
        return 0;

    case "scan" when args.Length >= 2:
        return await ScanAsync(args[1]);

    default:
        PrintUsage();
        return 1;
}

async Task<int> ScanAsync(string path)
{
    IEnumerable<string> files;
    if (File.Exists(path))
    {
        files = new[] { path };
    }
    else if (Directory.Exists(path))
    {
        files = Directory.EnumerateFiles(path, "*", new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true
        });
    }
    else
    {
        Console.WriteLine($"Chemin introuvable : {path}");
        return 1;
    }

    int total = 0, threats = 0, degraded = 0;
    foreach (string file in files)
    {
        ScanResult result = await engine.ScanAsync(file);
        total++;

        if (result.IsDegraded)
        {
            degraded++;
            Console.WriteLine($"[ILLISIBLE] {file} : {result.ErrorMessage}");
            continue;
        }

        if (result.Level >= ThreatLevel.Moyen)
        {
            threats++;
        }

        WriteLevel(result.Level);
        Console.WriteLine($" {file}  (score {result.Score:0.00})");
        Console.WriteLine($"          SHA-256 : {result.Sha256}");
        foreach (Evidence evidence in result.Evidences)
        {
            Console.WriteLine($"          - {evidence.Name} (+{evidence.Weight:0.00}) : {evidence.Explanation}");
        }
    }

    Console.WriteLine();
    Console.WriteLine($"Terminé : {total} fichier(s) analysé(s), {threats} suspect(s), {degraded} illisible(s).");
    Console.WriteLine("Rappel : un résultat heuristique est une estimation, pas une preuve.");
    return 0;
}

static void WriteLevel(ThreatLevel level)
{
    Console.ForegroundColor = level switch
    {
        ThreatLevel.Critique => ConsoleColor.Red,
        ThreatLevel.Eleve => ConsoleColor.DarkYellow,
        ThreatLevel.Moyen => ConsoleColor.Yellow,
        _ => ConsoleColor.Green
    };
    Console.Write($"[{level.ToString().ToUpperInvariant()}]");
    Console.ResetColor();
}

static void PrintUsage()
{
    Console.WriteLine("Utilisation :");
    Console.WriteLine("  scan <fichier|dossier>   analyse un fichier ou un dossier");
    Console.WriteLine("  import <fichier.txt>     importe des signatures (sha256;nom;niveau)");
    Console.WriteLine("  count                    nombre de signatures en base");
}

/// <summary>Affiche les événements de sécurité (le miniSOC de Dev 5 les enregistrera dans son journal).</summary>
file sealed class ConsoleEventSink : ISecurityEventSink
{
    public void Publish(SecurityEvent securityEvent)
    {
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine($"  (événement miniSOC) {securityEvent.Source}/{securityEvent.Type} - {securityEvent.Severity}");
        Console.ResetColor();
    }
}
