using Microsoft.ML;
using Microsoft.ML.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

// ----------------------------------------------------------------------------------------------
//  Antivirus.AI.Trainer
//    dotnet run --project src\Antivirus.AI.Trainer -- --collect      -> construit data\pe_dataset.csv
//    dotnet run --project src\Antivirus.AI.Trainer                   -> entraîne et écrit models\mlnet_model.zip
//                                                                       (+ .sha256 et .metrics.json)
//    dotnet run --project src\Antivirus.AI.Trainer -- --eval "C:\Windows\System32" [--recursive]
//                                                                    -> mesure les faux positifs sur des
//                                                                       exécutables sains (réglage des seuils)
// ----------------------------------------------------------------------------------------------

var ml = new MLContext(seed: 42);

string FindDataDir()
{
    // Priorité à la variable ANTIVIRUS_DATA_DIR, sinon premier dossier « data » contenant benign ou malware,
    // en remontant depuis le dossier courant (la racine du dépôt quand on lance depuis PowerShell).
    string? env = Environment.GetEnvironmentVariable("ANTIVIRUS_DATA_DIR");
    if (!string.IsNullOrWhiteSpace(env) && Directory.Exists(env)) return env;

    var dir = new DirectoryInfo(Directory.GetCurrentDirectory());
    while (dir != null)
    {
        var cand = Path.Combine(dir.FullName, "data");
        bool hasBenign = Directory.Exists(Path.Combine(cand, "benign"));
        bool hasMalware = Directory.Exists(Path.Combine(cand, "malware"));
        if (hasBenign || hasMalware)
        {
            int nb = hasBenign ? Directory.GetFiles(Path.Combine(cand, "benign")).Length : 0;
            int nm = hasMalware ? Directory.GetFiles(Path.Combine(cand, "malware")).Length : 0;
            Console.WriteLine($"Data : {cand} -> {nb} sains, {nm} malwares");
            return cand;
        }
        dir = dir.Parent;
    }

    var fallback = Path.Combine(Directory.GetCurrentDirectory(), "data");
    Console.WriteLine($"Aucun dossier data trouvé : utilisation de {fallback}");
    return fallback;
}

string dataDir = FindDataDir();
string csvPath = Path.Combine(dataDir, "pe_dataset.csv");
// Le dossier « models » est placé à côté de « data », à la racine du dépôt : le moteur IA
// le retrouve en remontant les dossiers depuis son exécutable.
string modelsDir = Environment.GetEnvironmentVariable("ANTIVIRUS_MODELS_DIR")
    ?? Path.Combine(Directory.GetParent(dataDir)?.FullName ?? Directory.GetCurrentDirectory(), "models");
Directory.CreateDirectory(modelsDir);

if (args.Contains("--collect"))
{
    Console.WriteLine($"Collecte : {dataDir}");
    var lines = new List<string>();
    lines.Add("FileSizeLog,Entropy,SectionCount,ImportCount,Label");
    int b = 0;
    int m = 0;
    foreach (var f in Directory.GetFiles(Path.Combine(dataDir, "benign"), "*.exe"))
    {
        try
        {
            var feat = GetFeatures(f);
            lines.Add(string.Create(CultureInfo.InvariantCulture, $"{feat.FileSizeLog},{feat.Entropy},{feat.SectionCount},{feat.ImportCount},False"));
            b++;
        }
        catch { }
    }
    foreach (var f in Directory.GetFiles(Path.Combine(dataDir, "malware")))
    {
        if (Path.GetExtension(f).ToLower() is ".zip" or ".txt" or ".csv") continue;
        try
        {
            var feat = GetFeatures(f);
            lines.Add(string.Create(CultureInfo.InvariantCulture, $"{feat.FileSizeLog},{feat.Entropy},{feat.SectionCount},{feat.ImportCount},True"));
            m++;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Skip {Path.GetFileName(f)} : {ex.Message}");
        }
    }
    File.WriteAllLines(csvPath, lines);
    Console.WriteLine($"Benins : {b} | Malwares : {m}");
    return;
}

if (args.Contains("--eval"))
{
    int evalIdx = Array.IndexOf(args, "--eval");
    string evalFolder = evalIdx + 1 < args.Length && !args[evalIdx + 1].StartsWith("--")
        ? args[evalIdx + 1]
        : Environment.GetFolderPath(Environment.SpecialFolder.System);
    string evalModelFile = Path.Combine(modelsDir, "mlnet_model.zip");

    if (!File.Exists(evalModelFile))
    {
        Console.WriteLine($"Modèle introuvable : {evalModelFile} (lance d'abord l'entraînement).");
        return;
    }

    var evalModel = ml.Model.Load(evalModelFile, out _);
    var evalEngine = ml.Model.CreatePredictionEngine<PeInput, PeOutput>(evalModel);
    var evalOptions = new EnumerationOptions
    {
        IgnoreInaccessible = true,
        RecurseSubdirectories = args.Contains("--recursive")
    };

    Console.WriteLine($"Évaluation sur des exécutables SAINS : {evalFolder}");
    var evalScores = new List<(string File, float Score)>();
    foreach (var evalFile in Directory.EnumerateFiles(evalFolder, "*.exe", evalOptions))
    {
        try
        {
            if (new FileInfo(evalFile).Length > 50_000_000) continue;
            var evalFeat = GetFeatures(evalFile);
            evalScores.Add((evalFile, evalEngine.Predict(evalFeat).Probability));
        }
        catch { }
    }

    if (evalScores.Count == 0)
    {
        Console.WriteLine("Aucun exécutable analysé.");
        return;
    }

    Console.WriteLine($"Fichiers analysés : {evalScores.Count}");
    foreach (double evalThreshold in new[] { 0.4, 0.5, 0.7, 0.9 })
    {
        int flagged = evalScores.Count(x => x.Score >= evalThreshold);
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"  seuil {evalThreshold:F2} : {flagged} faux positifs ({100.0 * flagged / evalScores.Count:F1} %)"));
    }

    Console.WriteLine("Les 10 fichiers sains les plus suspectés :");
    foreach (var top in evalScores.OrderByDescending(x => x.Score).Take(10))
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  {top.Score:F3}  {top.File}"));

    Console.WriteLine("Si trop de faux positifs : monte ANTIVIRUS_AI_MEDIUM_THRESHOLD / ANTIVIRUS_AI_HIGH_THRESHOLD.");
    return;
}

if (args.Contains("--metrics"))
{
    // Mesure un modèle DÉJÀ entraîné (ex. fourni par un autre membre) sur les fichiers locaux
    // data\benign (sains) et data\malware (malveillants), puis écrit mlnet_model.metrics.json
    // pour la page « Moteur IA ». Aucun réentraînement : le modèle n'est pas modifié.
    string metricsModelFile = Path.Combine(modelsDir, "mlnet_model.zip");
    if (!File.Exists(metricsModelFile))
    {
        Console.WriteLine($"Modèle introuvable : {metricsModelFile}");
        return;
    }

    var metricsModel = ml.Model.Load(metricsModelFile, out _);
    var metricsEngine = ml.Model.CreatePredictionEngine<PeInput, PeOutput>(metricsModel);

    int mtp = 0, mfp = 0, mfn = 0, mtn = 0, nBenign = 0, nMalware = 0;

    void Measure(string folder, bool isMalware)
    {
        if (!Directory.Exists(folder)) return;
        foreach (var file in Directory.EnumerateFiles(folder))
        {
            try
            {
                if (new FileInfo(file).Length > 50_000_000) continue;
                var head = new byte[2];
                using (var s = File.OpenRead(file)) { if (s.Read(head, 0, 2) < 2) continue; }
                if (head[0] != (byte)'M' || head[1] != (byte)'Z') continue; // exécutables PE uniquement

                bool flagged = metricsEngine.Predict(GetFeatures(file)).Probability >= 0.5f;
                if (isMalware) { nMalware++; if (flagged) mtp++; else mfn++; }
                else { nBenign++; if (flagged) mfp++; else mtn++; }
            }
            catch { }
        }
    }

    Measure(Path.Combine(dataDir, "benign"), false);
    Measure(Path.Combine(dataDir, "malware"), true);

    double mPrecision = mtp + mfp == 0 ? 0 : (double)mtp / (mtp + mfp);
    double mRecall = mtp + mfn == 0 ? 0 : (double)mtp / (mtp + mfn);
    double mF1 = mPrecision + mRecall == 0 ? 0 : 2 * mPrecision * mRecall / (mPrecision + mRecall);

    Console.WriteLine($"Sains : {nBenign} | Malveillants : {nMalware}");
    Console.WriteLine($"Precision: {mPrecision:P2}");
    Console.WriteLine($"Recall   : {mRecall:P2}");
    Console.WriteLine($"F1       : {mF1:P2}");
    Console.WriteLine($"TP={mtp} FP={mfp} FN={mfn} TN={mtn}");
    if (nMalware == 0) Console.WriteLine("Attention : aucun malware dans data\\malware, le rappel ne peut pas être mesuré.");

    var measured = new
    {
        Version = "1.0-lightgbm (Dev 2)",
        TrainedAt = File.GetLastWriteTimeUtc(metricsModelFile),
        DatasetName = "Évaluation locale (data\\benign + data\\malware)",
        BenignCount = nBenign,
        MalwareCount = nMalware,
        Precision = mPrecision,
        Recall = mRecall,
        F1 = mF1,
        TruePositives = mtp,
        FalsePositives = mfp,
        FalseNegatives = mfn,
        TrueNegatives = mtn
    };
    string measuredPath = Path.ChangeExtension(metricsModelFile, ".metrics.json");
    File.WriteAllText(measuredPath, JsonSerializer.Serialize(measured, new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"Métriques écrites : {measuredPath}");
    return;
}

Console.WriteLine($"Chargement : {csvPath}");
var allRows = File.ReadAllLines(csvPath).Skip(1).Select(l => l.Split(',')).Select(p => new PeInput
{
    FileSizeLog = float.Parse(p[0], CultureInfo.InvariantCulture),
    Entropy = float.Parse(p[1], CultureInfo.InvariantCulture),
    SectionCount = float.Parse(p[2], CultureInfo.InvariantCulture),
    ImportCount = float.Parse(p[3], CultureInfo.InvariantCulture),
    Label = bool.Parse(p[4])
}).ToList();

var rnd = new Random(42);
var benigns = allRows.Where(x => !x.Label).OrderBy(_ => rnd.Next()).ToList();
var malwares = allRows.Where(x => x.Label).OrderBy(_ => rnd.Next()).ToList();
int bTest = (int)(benigns.Count * 0.2);
int mTest = Math.Max(2, (int)(malwares.Count * 0.2));
var testRows = benigns.Take(bTest).Concat(malwares.Take(mTest)).ToList();
var trainRows = benigns.Skip(bTest).Concat(malwares.Skip(mTest)).ToList();
var malwareTrain = trainRows.Where(x => x.Label).ToList();
var balanced = new List<PeInput>(trainRows);
for (int i = 0; i < 60; i++) balanced.AddRange(malwareTrain);
Console.WriteLine($"Train : {balanced.Count(x => !x.Label)} benins / {balanced.Count(x => x.Label)} malwares");
var trainSet = ml.Data.LoadFromEnumerable(balanced);
var testSet = ml.Data.LoadFromEnumerable(testRows);
var pipeline = ml.Transforms.Concatenate("Features", nameof(PeInput.FileSizeLog), nameof(PeInput.Entropy), nameof(PeInput.SectionCount), nameof(PeInput.ImportCount)).Append(ml.BinaryClassification.Trainers.LightGbm(labelColumnName: "Label", featureColumnName: "Features", numberOfLeaves: 31, numberOfIterations: 200, learningRate: 0.05, minimumExampleCountPerLeaf: 5));
Console.WriteLine("Entrainement...");
var model = pipeline.Fit(trainSet);
var pred = model.Transform(testSet);
var metrics = ml.BinaryClassification.Evaluate(pred, labelColumnName: "Label");
var counts = metrics.ConfusionMatrix.Counts;
double tp = counts[0][0];
double fn = counts[0][1];
double fp = counts[1][0];
double tn = counts[1][1];
Console.WriteLine($"Accuracy : {metrics.Accuracy:P2}");
Console.WriteLine($"Precision: {metrics.PositivePrecision:P2}");
Console.WriteLine($"Recall   : {metrics.PositiveRecall:P2}");
Console.WriteLine($"F1       : {metrics.F1Score:P2}");
Console.WriteLine($"TP={tp} FP={fp} FN={fn} TN={tn}");
string modelPath = Path.Combine(modelsDir, "mlnet_model.zip");
ml.Model.Save(model, trainSet.Schema, modelPath);
Console.WriteLine($"Modele : {modelPath}");

// Empreinte SHA-256 : le moteur IA refuse de charger un modèle dont l'empreinte ne correspond pas.
string modelSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(modelPath)));
File.WriteAllText(modelPath + ".sha256", modelSha);
Console.WriteLine($"SHA-256  : {modelSha}");

// Métriques lues par la page « Moteur IA » de l'application.
var metricsExport = new
{
    Version = "1.0-lightgbm",
    TrainedAt = DateTime.UtcNow,
    DatasetName = Path.GetFileName(csvPath),
    BenignCount = allRows.Count(x => !x.Label),
    MalwareCount = allRows.Count(x => x.Label),
    Precision = metrics.PositivePrecision,
    Recall = metrics.PositiveRecall,
    F1 = metrics.F1Score,
    TruePositives = (int)tp,
    FalsePositives = (int)fp,
    FalseNegatives = (int)fn,
    TrueNegatives = (int)tn
};
string metricsPath = Path.ChangeExtension(modelPath, ".metrics.json");
File.WriteAllText(metricsPath, JsonSerializer.Serialize(metricsExport, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Métriques : {metricsPath}");

PeInput GetFeatures(string path)
{
    var bytes = File.ReadAllBytes(path);
    float sizeLog = (float)Math.Log10(bytes.Length + 1);
    int sample = Math.Min(bytes.Length, 2000000);
    var freq = new long[256];
    for (int i = 0; i < sample; i++) freq[bytes[i]]++;
    double entropy = 0;
    foreach (var c in freq)
    {
        if (c == 0) continue;
        double p = (double)c / sample;
        entropy -= p * Math.Log2(p);
    }
    int sec = 0;
    int imp = 0;
    try
    {
        if (bytes.Length > 64 && bytes[0] == 'M' && bytes[1] == 'Z')
        {
            int pe = BitConverter.ToInt32(bytes, 0x3C);
            if (pe > 0 && pe + 24 < bytes.Length && bytes[pe] == 'P' && bytes[pe + 1] == 'E')
            {
                sec = BitConverter.ToUInt16(bytes, pe + 6);
                ushort optSize = BitConverter.ToUInt16(bytes, pe + 20);
                int opt = pe + 24;
                if (sec > 0 && sec < 100)
                {
                    ushort magic = BitConverter.ToUInt16(bytes, opt);
                    bool is64 = magic == 0x20b;
                    int dirOff = opt + (is64 ? 112 : 96);
                    uint rva = BitConverter.ToUInt32(bytes, dirOff);
                    if (rva != 0)
                    {
                        int table = opt + optSize;
                        long impOff = -1;
                        for (int i = 0; i < sec; i++)
                        {
                            int s = table + i * 40;
                            if (s + 40 > bytes.Length) break;
                            uint vs = BitConverter.ToUInt32(bytes, s + 8);
                            uint va = BitConverter.ToUInt32(bytes, s + 12);
                            uint rs = BitConverter.ToUInt32(bytes, s + 16);
                            uint rp = BitConverter.ToUInt32(bytes, s + 20);
                            if (rva >= va && rva < va + Math.Max(vs, rs))
                            {
                                impOff = rp + (rva - va);
                                break;
                            }
                        }
                        if (impOff >= 0 && impOff < bytes.Length)
                        {
                            for (int k = 0; k < 500; k++)
                            {
                                long off = impOff + k * 20;
                                if (off + 20 > bytes.Length) break;
                                bool zero = true;
                                for (int j = 0; j < 20; j++)
                                {
                                    if (bytes[off + j] != 0) { zero = false; break; }
                                }
                                if (zero) break;
                                imp++;
                            }
                        }
                    }
                }
            }
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[GetFeatures] {ex.Message}");
    }
    return new PeInput
    {
        FileSizeLog = sizeLog,
        Entropy = (float)entropy,
        SectionCount = sec,
        ImportCount = imp,
        Label = false
    };
}

public class PeInput
{
    [LoadColumn(0)] public float FileSizeLog { get; set; }
    [LoadColumn(1)] public float Entropy { get; set; }
    [LoadColumn(2)] public float SectionCount { get; set; }
    [LoadColumn(3)] public float ImportCount { get; set; }
    [LoadColumn(4)] public bool Label { get; set; }
}

public class PeOutput
{
    [ColumnName("PredictedLabel")] public bool PredictedLabel { get; set; }
    public float Probability { get; set; }
}
