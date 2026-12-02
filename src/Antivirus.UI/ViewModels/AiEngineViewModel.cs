using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;

namespace Antivirus.UI.ViewModels;

public partial class AiEngineViewModel : ObservableObject
{
    private readonly IAiEngine _ai;

    public AiEngineViewModel(IAiEngine ai)
    {
        _ai = ai;
        var m = ai.GetModelInfo();
        IsLoaded = m.IsLoaded;
        ModelName = $"{m.Name} · {m.Version}";
        Status = m.IsLoaded ? "Modèle chargé" : "Modèle indisponible : l'analyse continue en mode dégradé";
        Integrity = m.HashVerified ? "Hash du modèle vérifié" : "Hash du modèle NON vérifié";

        // Pas de date d'entraînement connue (aucun modèle chargé) : on n'affiche pas « 1 janvier 0001 ».
        TrainedAt = m.TrainedAt == DateTime.MinValue
            ? "— (aucun modèle entraîné chargé)"
            : Formatters.ToLocal(m.TrainedAt).ToString("d MMMM yyyy", Formatters.Fr);

        Dataset = m.DatasetName;
        Counts = $"{Formatters.Number(m.BenignCount)} bénins · {Formatters.Number(m.MalwareCount)} malveillants";
        Precision = Formatters.Percent(m.Precision);
        Recall = Formatters.Percent(m.Recall);
        F1 = Formatters.Percent(m.F1);
        Tp = Formatters.Number(m.TruePositives);
        Fp = Formatters.Number(m.FalsePositives);
        Fn = Formatters.Number(m.FalseNegatives);
        Tn = Formatters.Number(m.TrueNegatives);

        EngineMode = m.IsLoaded
            ? "Analyse effectuée par le modèle LightGBM entraîné."
            : "Aucun modèle entraîné : l'analyse utilise la formule statistique de secours (score plafonné à 55 %).";
    }

    // ---------------------------------------------------------------------------------------
    //  Informations sur le modèle
    // ---------------------------------------------------------------------------------------

    public bool IsLoaded { get; }
    public string ModelName { get; }
    public string Status { get; }
    public string Integrity { get; }
    public string TrainedAt { get; }
    public string Dataset { get; }
    public string Counts { get; }
    public string Precision { get; }
    public string Recall { get; }
    public string F1 { get; }
    public string Tp { get; }
    public string Fp { get; }
    public string Fn { get; }
    public string Tn { get; }
    public string EngineMode { get; }

    // ---------------------------------------------------------------------------------------
    //  Analyse IA d'un fichier choisi par l'utilisateur
    // ---------------------------------------------------------------------------------------

    public ObservableCollection<EvidenceRow> Features { get; } = new();

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AnalyzeFileCommand))]
    private bool _isAnalyzing;

    [ObservableProperty] private bool _hasResult;
    [ObservableProperty] private string _resultFile = "";
    [ObservableProperty] private string _resultScore = "";
    [ObservableProperty] private string _resultVerdict = "";
    [ObservableProperty] private ThreatLevel _resultLevel = ThreatLevel.Faible;
    [ObservableProperty] private string _resultExplanation = "";
    [ObservableProperty] private string _analysisMessage = "Choisissez un fichier exécutable (.exe, .dll) pour voir ce que l'IA en pense.";

    private bool CanAnalyze() => !IsAnalyzing;

    [RelayCommand(CanExecute = nameof(CanAnalyze))]
    private async Task AnalyzeFileAsync()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choisir un fichier à analyser par l'IA",
            Filter = "Exécutables Windows (*.exe;*.dll;*.sys;*.scr;*.ocx)|*.exe;*.dll;*.sys;*.scr;*.ocx|Tous les fichiers (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true) return;

        string path = dialog.FileName;
        IsAnalyzing = true;
        HasResult = false;
        Features.Clear();
        AnalysisMessage = "Analyse IA en cours…";

        try
        {
            ScanResult result = await _ai.ScanFileAsync(path);
            ResultFile = path;

            if (result.NotApplicable)
            {
                AnalysisMessage = "Ce fichier n'est pas un exécutable Windows (format PE) : l'IA ne l'analyse pas. " +
                                  "Les autres types de fichiers sont couverts par les signatures et l'heuristique.";
                return;
            }

            ResultLevel = result.Level;
            ResultScore = Formatters.Percent(result.Score);
            ResultVerdict = result.Score >= 0.7 ? "Malveillant"
                          : result.Score >= 0.4 ? "Suspect"
                          : "Probablement sain";
            ResultExplanation = Explain(result);

            foreach (var e in result.Evidence) Features.Add(new EvidenceRow(e));

            HasResult = true;
            AnalysisMessage = "Analyse terminée.";
        }
        catch (Exception ex)
        {
            AnalysisMessage = "Impossible d'analyser ce fichier : " + ex.Message;
        }
        finally
        {
            IsAnalyzing = false;
        }
    }

    private static string Explain(ScanResult r)
    {
        string main = r.Evidence.OrderByDescending(e => e.Weight).FirstOrDefault()?.Name.Replace("IA:", "") ?? "aucune";

        if (r.Score >= 0.7)
            return $"L'IA estime ce fichier très probablement malveillant. Caractéristique la plus marquée : {main}. " +
                   "Mettez-le en quarantaine s'il ne vient pas d'une source de confiance.";
        if (r.Score >= 0.4)
            return $"L'IA trouve ce fichier suspect, surtout à cause de : {main}. " +
                   "Les installateurs et programmes compressés légitimes peuvent donner ce résultat : vérifiez sa provenance.";
        return "Les caractéristiques de ce fichier ressemblent à celles d'un programme normal. " +
               "L'IA ne relève rien d'inquiétant.";
    }
}
