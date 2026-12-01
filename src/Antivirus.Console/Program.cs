using Antivirus.AI;
using Antivirus.Core;

if (args.Length != 1 || string.IsNullOrWhiteSpace(args[0]))
{
    Console.Error.WriteLine("Usage : dotnet run --project src/Antivirus.Console/Antivirus.Console.csproj -- <chemin-vers-un-fichier>");
    return 2;
}

var path = args[0];
var result = VerifyModel.VerifierUnFichier(path, securityEventSink: new ConsoleSecurityEventSink());

Console.WriteLine();
Console.WriteLine("=== Résultat de l'analyse IA ===");
Console.WriteLine($"Fichier       : {result.File.Path}");
Console.WriteLine($"SHA-256       : {result.File.Sha256 ?? "non calculé"}");
Console.WriteLine($"Score IA      : {result.Score:P2}");
Console.WriteLine($"Verdict IA    : {(result.IsDegraded ? "INDISPONIBLE" : result.NotApplicable ? "NON APPLICABLE" : result.Level is ThreatLevel.Eleve or ThreatLevel.Critique ? "INFECTÉ (estimation)" : "BÉNIN (estimation)")}");
Console.WriteLine($"Niveau        : {result.Level}");
Console.WriteLine($"Mode dégradé  : {(result.IsDegraded ? "oui" : "non")}");
Console.WriteLine($"Non applicable: {(result.NotApplicable ? "oui" : "non")}");
Console.WriteLine("Pourquoi      :");
foreach (var evidence in result.Evidence)
    Console.WriteLine($"  - {evidence.Explanation}");

return result.IsDegraded ? 2 : 0;

file sealed class ConsoleSecurityEventSink : ISecurityEventSink
{
    public void Emit(SecurityEvent securityEvent) =>
        Console.WriteLine($"Événement IA  : score enregistré ({securityEvent.Detail})");
}
