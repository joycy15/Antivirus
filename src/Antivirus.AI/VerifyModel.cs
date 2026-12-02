using Microsoft.ML;
using System;
using System.IO;
using Microsoft.ML.Data;
using System.Globalization;
using System.Security.Cryptography;
using Antivirus.Core; // <- on utilise les VRAIS AiPrediction / ScanResult qui existent déjà

namespace Antivirus.AI
{
#if false
public class VerifyModel
    {
        public static ScanResult VerifierUnFichier(string fileToTest)
        {
            string modelPath = @"D:\MesProgrammesD\Antivirus\models\mlnet_model.zip";
            var ml = new MLContext();

            if (!File.Exists(modelPath))
            {
                Console.WriteLine("❌ Modèle introuvable : " + modelPath);
                return null;
            }

            ITransformer model = ml.Model.Load(modelPath, out var schema);
            var engine = ml.Model.CreatePredictionEngine<PeFeatures, AiPrediction>(model);
            Console.WriteLine("✅ Modèle chargé : " + modelPath);

            var fi = new FileInfo(fileToTest);
            var features = new PeFeatures
            {
                FileSize = fi.Length,
                Entropy = 5.2f,
                NumSections = 5,
                NumImports = 120
            };

            AiPrediction pred = engine.Predict(features);

            string explanation = "";
            if (features.Entropy > 7.0f) explanation += "Entropie très haute. ";
            if (features.NumImports > 300) explanation += "Trop d'imports suspects. ";
            if (features.NumSections > 8) explanation += "Trop de sections. ";
            if (explanation == "") explanation = "Caractéristiques normales, ressemble à un fichier bénin.";

            // On remplit le ScanResult qui existe déjà dans ton projet
            var result = new ScanResult
            {
                FilePath = fileToTest,
                Prediction = pred,
                Explanation = explanation,
                Time = DateTime.Now
            };

            Console.WriteLine($"\n--- ScanResult ---");
            Console.WriteLine($"Fichier : {result.FilePath}");
            Console.WriteLine($"Verdict : {(pred.IsMalware ? "MALWARE" : "BÉNIN")}");
            Console.WriteLine($"Probabilité : {pred.Probability:P2}");
            Console.WriteLine($"Explication : {result.Explanation}");

            string logLine = $"{result.Time:yyyy-MM-dd HH:mm:ss} | {Path.GetFileName(result.FilePath)} | {(pred.IsMalware ? "MALWARE" : "BENIN")} | {pred.Probability:P2} | {result.Explanation}";
            File.AppendAllText(@"D:\MesProgrammesD\Antivirus\models\predictions.log", logLine + Environment.NewLine);
            return result;
        }
    }
}
#endif

}

namespace Antivirus.AI
{

public static class VerifyModel
{
    private const string ModelFileName = "mlnet_model.zip";
    private const string ModelHashEnvironmentVariable = "ANTIVIRUS_MODEL_SHA256";
    private const string ModelPathEnvironmentVariable = "ANTIVIRUS_MODEL_PATH";

    public static ScanResult VerifierUnFichier(string fileToTest, string? modelPath = null, ISecurityEventSink? securityEventSink = null)
    {
        var metadata = CreateMetadata(fileToTest);
        if (!File.Exists(fileToTest)) return Degraded(metadata, "Fichier introuvable : impossible d'effectuer l'analyse.");
        try { metadata = metadata with { Sha256 = ComputeSha256(fileToTest) }; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { return Degraded(metadata, "Fichier inaccessible : le SHA-256 n'a pas pu être calculé."); }
        if (!PeFeatureExtractor.TryExtract(fileToTest, out var features))
            return new ScanResult(metadata, 0, ThreatLevel.Faible, [new Evidence("Type de fichier", 0, "Fichier non PE : analyse IA non applicable.")], false, true);
        modelPath ??= Environment.GetEnvironmentVariable(ModelPathEnvironmentVariable) ?? FindModelPath();
        if (!TryVerifyModel(modelPath, out var modelError)) return Degraded(metadata, modelError);
        try
        {
            var ml = new MLContext(seed: 42);
            var model = ml.Model.Load(modelPath, out _);
            var engine = ml.Model.CreatePredictionEngine<ModelInput, ModelPrediction>(model);
            var prediction = engine.Predict(new ModelInput(features));
            var score = Math.Clamp((double)prediction.Probability, 0, 1);
            var level = GetThreatLevel(score);
            var aiPrediction = new AiPrediction(score, score >= Threshold("ANTIVIRUS_AI_MEDIUM_THRESHOLD", .4) ? AiClass.Suspect : AiClass.Benin, GetInfluentialFeatures(features));
            if (score >= Threshold("ANTIVIRUS_AI_HIGH_THRESHOLD", .7)) aiPrediction = aiPrediction with { Class = AiClass.Malveillant };
            var evidence = aiPrediction.TopFeatures.Select(f => new Evidence($"IA:{f.Name}", f.Influence, $"La caractéristique {f.Name} contribue à l'estimation IA (score {score:F2}).")).ToArray();
            securityEventSink?.Emit(new SecurityEvent(DateTime.Now, "Antivirus.AI", "AiPrediction", level, fileToTest, $"Estimation IA : score={score:F2}, classe={aiPrediction.Class}, caractéristiques={string.Join(", ", aiPrediction.TopFeatures.Select(f => f.Name))}"));
            return new ScanResult(metadata, score, level, evidence, false, false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException)
        { return Degraded(metadata, $"Modèle indisponible : chargement ou prédiction impossible ({ex.Message})."); }
    }

    private static ScanResult Degraded(FileMetadata m, string e) => new(m, 0, ThreatLevel.Faible, [new Evidence("Analyse IA", 0, e)], true, false);
    private static FileMetadata CreateMetadata(string p) { try { var i = new FileInfo(p); return new(p, i.Exists ? i.Length : 0, i.Exists ? i.CreationTime : DateTime.Now, i.Exists ? i.LastWriteTime : DateTime.Now, null); } catch { return new(p, 0, DateTime.Now, DateTime.Now, null); } }
    private static string ComputeSha256(string p) { using var h = SHA256.Create(); using var s = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan); return Convert.ToHexString(h.ComputeHash(s)); }
    private static string FindModelPath() { var d = new DirectoryInfo(AppContext.BaseDirectory); while (d is not null) { var p = Path.Combine(d.FullName, "models", ModelFileName); if (File.Exists(p)) return p; d = d.Parent; } return Path.Combine(Directory.GetCurrentDirectory(), "models", ModelFileName); }
    private static bool TryVerifyModel(string p, out string e) { e = ""; if (!File.Exists(p)) { e = "Modèle indisponible : fichier modèle absent."; return false; } var expected = Environment.GetEnvironmentVariable(ModelHashEnvironmentVariable); var sidecar = p + ".sha256"; if (string.IsNullOrWhiteSpace(expected) && File.Exists(sidecar)) expected = File.ReadAllText(sidecar).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(); if (string.IsNullOrWhiteSpace(expected)) { e = "Modèle indisponible : hash de référence absent."; return false; } if (!ComputeSha256(p).Equals(expected.Trim(), StringComparison.OrdinalIgnoreCase)) { e = "Modèle indisponible : vérification du hash échouée."; return false; } return true; }
    private static double Threshold(string n, double d) => double.TryParse(Environment.GetEnvironmentVariable(n), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? Math.Clamp(v, 0, 1) : d;
    private static ThreatLevel GetThreatLevel(double s) => s >= Threshold("ANTIVIRUS_AI_CRITICAL_THRESHOLD", .9) ? ThreatLevel.Critique : s >= Threshold("ANTIVIRUS_AI_HIGH_THRESHOLD", .7) ? ThreatLevel.Eleve : s >= Threshold("ANTIVIRUS_AI_MEDIUM_THRESHOLD", .4) ? ThreatLevel.Moyen : ThreatLevel.Faible;
    private static IReadOnlyList<AiFeature> GetInfluentialFeatures(PeFeatures f) => new[] { new AiFeature("Entropie", Math.Clamp(f.Entropy / 8, 0, 1)), new AiFeature("Nombre de sections", Math.Clamp(f.SectionCount / 12, 0, 1)), new AiFeature("Nombre d'imports", Math.Clamp(f.ImportCount / 20, 0, 1)), new AiFeature("Taille logarithmique", Math.Clamp(f.FileSizeLog / 8, 0, 1)) }.OrderByDescending(x => x.Influence).Take(3).ToArray();
    private sealed class ModelInput
    {
        public float FileSizeLog { get; set; }
        public float Entropy { get; set; }
        public float SectionCount { get; set; }
        public float ImportCount { get; set; }
        public ModelInput(PeFeatures f) { FileSizeLog = (float)f.FileSizeLog; Entropy = (float)f.Entropy; SectionCount = (float)f.SectionCount; ImportCount = (float)f.ImportCount; }
    }

    private sealed class ModelPrediction { [ColumnName("PredictedLabel")] public bool IsMalware { get; set; } public float Probability { get; set; } public float Score { get; set; } }
}
}
