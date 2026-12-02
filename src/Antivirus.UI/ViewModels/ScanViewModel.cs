using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

public abstract partial class ScanViewModel : ObservableObject
{
    private readonly IScanOrchestrator _orchestrator;
    private readonly IDialogService _dialogs;
    private CancellationTokenSource? _cts;

    protected ScanViewModel(IScanOrchestrator orchestrator, IDialogService dialogs,
        ScanType type, string title, string description)
    {
        _orchestrator = orchestrator;
        _dialogs = dialogs;
        Type = type;
        Title = title;
        Description = description;
    }

    public ScanType Type { get; }
    public string Title { get; }
    public string Description { get; }
    public bool IsCustom => Type == ScanType.Personnalisee;
    public ObservableCollection<DetectionRow> Results { get; } = new();

    [ObservableProperty] private double _percent;
    [ObservableProperty] private int _filesScanned;
    [ObservableProperty] private int _threatsFound;
    [ObservableProperty] private string _currentFile = "";
    [ObservableProperty] private string _message = "Prêt à analyser.";
    [ObservableProperty] private bool _hasRun;

    // Résumé en clair affiché après l'analyse.
    [ObservableProperty] private bool _hasExplanation;
    [ObservableProperty] private string _explanationHeadline = "";
    [ObservableProperty] private string _explanationDetails = "";
    [ObservableProperty] private string _explanationActions = "";
    [ObservableProperty] private string _explanationNote = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand))]
    private bool _isRunning;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand))]
    private string _selectedPath = "";

    private bool CanStart() => !IsRunning && (!IsCustom || !string.IsNullOrWhiteSpace(SelectedPath));

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task StartAsync()
    {
        Results.Clear();
        Percent = 0; FilesScanned = 0; ThreatsFound = 0; CurrentFile = "";
        HasExplanation = false;
        Message = "Analyse en cours…";
        HasRun = true;
        IsRunning = true;
        _cts = new CancellationTokenSource();

        var progress = new Progress<ScanProgress>(p =>
        {
            Percent = p.Percent; FilesScanned = p.FilesScanned; ThreatsFound = p.Threats; CurrentFile = p.CurrentFile;
        });

        try
        {
            var summary = await _orchestrator.RunScanAsync(Type, IsCustom ? SelectedPath : null, progress, _cts.Token);
            foreach (var d in summary.Detections) Results.Add(new DetectionRow(d));
            Percent = 100; FilesScanned = summary.FilesScanned; ThreatsFound = summary.Threats; CurrentFile = "";
            Message = summary.IsDegraded
                ? "Analyse terminée en mode dégradé : un moteur est indisponible."
                : $"Analyse terminée en {Formatters.Duration(summary.Duration)} : {summary.Threats} menace(s) détectée(s).";

            ShowExplanation(summary);
        }
        catch (OperationCanceledException) { Message = "Analyse annulée."; }
        catch (Exception ex) { Message = "Erreur pendant l'analyse : " + ex.Message; }
        finally
        {
            IsRunning = false;
            _cts?.Dispose();
            _cts = null;
        }
    }

    private void ShowExplanation(ScanSummary summary)
    {
        try
        {
            var explanation = ScanExplainer.Explain(summary);
            ExplanationHeadline = explanation.Headline;
            ExplanationDetails = explanation.Details;
            ExplanationActions = explanation.Actions;
            ExplanationNote = explanation.Note;
            HasExplanation = true;
        }
        catch
        {
            // Le résumé est un confort : une erreur ici ne doit jamais masquer les résultats de l'analyse.
            HasExplanation = false;
        }
    }

    [RelayCommand]
    private void Cancel() => _cts?.Cancel();

    [RelayCommand]
    private void Browse()
    {
        var folder = _dialogs.PickFolder();
        if (folder is not null) SelectedPath = folder;
    }
}

public sealed class QuickScanViewModel : ScanViewModel
{
    public QuickScanViewModel(IScanOrchestrator o, IDialogService d)
        : base(o, d, ScanType.Rapide, "Analyse rapide",
               "Examine les emplacements les plus exposés : Téléchargements, Documents, Bureau et dossiers temporaires.") { }
}

public sealed class FullScanViewModel : ScanViewModel
{
    public FullScanViewModel(IScanOrchestrator o, IDialogService d)
        : base(o, d, ScanType.Complete, "Analyse complète",
               "Examine tous les fichiers de l'ordinateur. Cette analyse peut durer longtemps.") { }
}

public sealed class CustomScanViewModel : ScanViewModel
{
    public CustomScanViewModel(IScanOrchestrator o, IDialogService d)
        : base(o, d, ScanType.Personnalisee, "Analyse personnalisée",
               "Choisissez le dossier à examiner.") { }
}
