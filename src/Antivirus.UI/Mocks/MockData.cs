using System.Security.Cryptography;
using System.Text;
using Antivirus.Core;

namespace Antivirus.UI.Mocks;

/// <summary>Données de démonstration partagées par les mocks (aucune analyse réelle).</summary>
internal static class MockData
{
    public static readonly string[] SampleNames = { "setup_gratuit.exe", "facture_2026.scr", "outil_patch.dll", "rapport.docx", "photo.jpg" };

    public static string Hash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    public static FileMetadata Meta(string path)
        => new(path, 482_000, DateTime.Now.AddDays(-3), DateTime.Now.AddHours(-1), Hash(path));

    public static ScanResult Result(string path)
    {
        var name = Path.GetFileName(path).ToLowerInvariant();
        var meta = Meta(path);
        if (name.Contains("eicar") || name.Contains("gratuit") || name.Contains("keygen"))
            return new(meta, 0.98, ThreatLevel.Critique, new[]
            {
                new Evidence("Signature connue", 0.80, "Le hash correspond à une signature de la base locale."),
                new Evidence("Score IA élevé", 0.18, "Le modèle estime une forte probabilité de menace (estimation, pas une preuve).")
            });
        if (name.Contains("facture") || name.Contains("patch"))
            return new(meta, 0.77, ThreatLevel.Eleve, new[]
            {
                new Evidence("Extension double ou exécutable déguisé", 0.40, "Le type réel du fichier ne correspond pas à son extension."),
                new Evidence("Entropie élevée", 0.25, "Section compressée ou chiffrée, fréquente dans les paquets malveillants.")
            });
        return new(meta, 0.04, ThreatLevel.Faible, Array.Empty<Evidence>());
    }

    public static ScanResult Detection(int i)
    {
        string[] names = { "setup_gratuit.exe", "facture_2026.scr", "outil_patch.dll" };
        return Result($@"C:\Users\Etudiant\Downloads\{names[(i / 97) % 3]}");
    }

    // ----- Menaces (liste partagée, modifiée par MockQuarantineManager / MockFileMonitor) -----
    public static readonly List<ThreatAlert> Threats = new()
    {
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Downloads\setup_gratuit.exe", ThreatLevel.Critique, "Signature : correspondance · IA : 98 %", DateTime.Now.AddMinutes(-2), false),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Documents\facture_2026.scr", ThreatLevel.Eleve, "IA : 91 % · Heuristique : 3 indices", DateTime.Now.AddMinutes(-14), false),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\AppData\Local\Temp\outil_patch.dll", ThreatLevel.Moyen, "IA : 63 %", DateTime.Now.AddHours(-1), true),
        new(Guid.NewGuid(), @"C:\Tests\Eicar\eicar.com.txt", ThreatLevel.Critique, "Signature : EICAR-Test-File", DateTime.Now.AddHours(-3), true),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Downloads\keygen_pro.exe", ThreatLevel.Critique, "Signature : correspondance · IA : 96 %", DateTime.Now.AddDays(-1), true),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Documents\invoice.pdf.exe", ThreatLevel.Eleve, "Extension double · IA : 88 %", DateTime.Now.AddDays(-2), true),
    };

    public static readonly List<QuarantineItem> Quarantine = new()
    {
        new(Guid.NewGuid(), @"C:\Users\Etudiant\AppData\Local\Temp\outil_patch.dll", Hash("outil_patch"), DateTime.Now.AddHours(-1), ThreatLevel.Moyen),
        new(Guid.NewGuid(), @"C:\Tests\Eicar\eicar.com.txt", Hash("eicar"), DateTime.Now.AddHours(-3), ThreatLevel.Critique),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Downloads\keygen_pro.exe", Hash("keygen"), DateTime.Now.AddDays(-1), ThreatLevel.Critique),
        new(Guid.NewGuid(), @"C:\Users\Etudiant\Documents\invoice.pdf.exe", Hash("invoice"), DateTime.Now.AddDays(-2), ThreatLevel.Eleve),
    };

    private static SecurityEvent Ev(int minutesAgo, string source, string type, ThreatLevel sev, string? file, string detail)
        => new(DateTime.Now.AddMinutes(-minutesAgo), source, type, sev, file, detail);

    public static List<Incident> Incidents()
    {
        const string setup = @"C:\Users\Etudiant\Downloads\setup_gratuit.exe";
        const string facture = @"C:\Users\Etudiant\Documents\facture_2026.scr";
        const string eicar = @"C:\Tests\Eicar\eicar.com.txt";
        return new List<Incident>
        {
            new(Guid.NewGuid(), "R1 · Menace confirmée : setup_gratuit.exe", ThreatLevel.Critique, IncidentState.Ouvert, DateTime.Now.AddMinutes(-2), setup,
                new[]
                {
                    Ev(3, "Protection", "Fichier créé", ThreatLevel.Faible, setup, "Nouveau fichier dans Téléchargements."),
                    Ev(2, "Signatures", "Signature détectée", ThreatLevel.Critique, setup, "Le hash correspond à une signature connue."),
                    Ev(2, "IA", "Prédiction", ThreatLevel.Critique, setup, "Probabilité de menace : 98 % (classe : malveillant)."),
                },
                new[]
                {
                    new Evidence("Signature connue", 0.80, "Détecté par le moteur de signatures."),
                    new Evidence("Score IA élevé", 0.18, "Détecté aussi par l'IA : règle R1 (même fichier, deux moteurs)."),
                }, null),
            new(Guid.NewGuid(), "R2 · Exécutable suspect : facture_2026.scr", ThreatLevel.Eleve, IncidentState.Ouvert, DateTime.Now.AddMinutes(-14), facture,
                new[]
                {
                    Ev(15, "Signatures", "Heuristique", ThreatLevel.Moyen, facture, "3 règles heuristiques déclenchées."),
                    Ev(14, "IA", "Prédiction", ThreatLevel.Eleve, facture, "Probabilité de menace : 91 % (classe : suspect)."),
                },
                new[]
                {
                    new Evidence("Extension .scr déguisée", 0.40, "Écran de veille exécutable nommé comme une facture."),
                    new Evidence("Entropie élevée", 0.25, "Contenu probablement compressé ou chiffré."),
                }, null),
            new(Guid.NewGuid(), "R3 · Rafale de modifications dans Documents", ThreatLevel.Eleve, IncidentState.EnCoursAnalyse, DateTime.Now.AddHours(-5), null,
                new[]
                {
                    Ev(305, "Protection", "Fichier modifié", ThreatLevel.Faible, null, "58 fichiers modifiés en 8 secondes (seuil : 50 en 10 s)."),
                    Ev(304, "Services", "Règle R3", ThreatLevel.Eleve, null, "Comportement compatible avec un ransomware (scénario de test)."),
                },
                new[] { new Evidence("Rafale de modifications", 0.90, "Plus de N fichiers modifiés en moins de T secondes dans un dossier surveillé.") },
                "Test avec fichiers factices : à clore après vérification."),
            new(Guid.NewGuid(), "R4 · Restauration risquée : eicar.com.txt", ThreatLevel.Moyen, IncidentState.Clos, DateTime.Now.AddDays(-1), eicar,
                new[] { Ev(1440, "Protection", "Restauration demandée", ThreatLevel.Moyen, eicar, "Restauration d'un fichier de niveau critique, confirmée par l'utilisateur.") },
                new[] { new Evidence("Niveau critique", 0.70, "Le fichier avait été isolé avec un niveau critique.") },
                "Fichier de test EICAR, sans danger."),
        };
    }
}
