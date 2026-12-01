using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Antivirus.UI.ViewModels;

public partial class AiEngineViewModel : ObservableObject
{
    public AiEngineViewModel(IAiEngine ai)
    {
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
    }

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
}
