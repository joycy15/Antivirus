using System.Collections.ObjectModel;
using System.Text;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

public partial class IncidentsViewModel : ObservableObject, IDisposable
{
    private readonly IIncidentStore _store;
    private readonly IQuarantineManager _quarantine;
    private readonly ISecurityEventSink _sink;
    private readonly IDialogService _dialogs;

    public IncidentsViewModel(IIncidentStore store, IQuarantineManager quarantine,
        ISecurityEventSink sink, IDialogService dialogs)
    {
        _store = store; _quarantine = quarantine; _sink = sink; _dialogs = dialogs;
        _store.Changed += OnStoreChanged;
        _ = ReloadAsync(null);
    }

    public ObservableCollection<IncidentRow> Items { get; } = new();
    public bool HasSelection => Selected is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    [NotifyCanExecuteChangedFor(nameof(QuarantineFileCommand))]
    private IncidentRow? _selected;

    [ObservableProperty] private string _noteText = "";
    [ObservableProperty] private string _feedback = "";

    partial void OnSelectedChanged(IncidentRow? value)
    {
        NoteText = value?.Incident.Note ?? "";
        Feedback = "";
    }

    private async Task ReloadAsync(Guid? keepId)
    {
        try
        {
            var feedback = Feedback;
            var keep = keepId ?? Selected?.Id;
            var all = await _store.GetAllAsync();
            Items.Clear();
            foreach (var i in all.OrderByDescending(x => x.CreatedAt)) Items.Add(new IncidentRow(i));
            Selected = Items.FirstOrDefault(r => r.Id == keep) ?? Items.FirstOrDefault();
            Feedback = feedback;
        }
        catch (Exception ex) { Feedback = "Erreur de chargement : " + ex.Message; }
    }

    private bool CanQuarantineFile() => Selected?.HasFile == true;

    [RelayCommand(CanExecute = nameof(CanQuarantineFile))]
    private async Task QuarantineFileAsync()
    {
        if (Selected?.Incident.FilePath is not { } path) return;
        try
        {
            await _quarantine.QuarantineAsync(path, Selected.Severity);
            _sink.Emit(new SecurityEvent(DateTime.Now, "UI", "Mise en quarantaine depuis un incident",
                ThreatLevel.Moyen, path, $"Action de l'utilisateur sur : {Selected.Title}"));
            Feedback = "Fichier mis en quarantaine (réversible depuis la page Quarantaine).";
        }
        catch (Exception ex) { Feedback = "Échec de la mise en quarantaine : " + ex.Message; }
    }

    [RelayCommand] private Task SetInProgressAsync() => ChangeStateAsync(IncidentState.EnCoursAnalyse, "Incident passé « en cours d'analyse ».");
    [RelayCommand] private Task CloseIncidentAsync() => ChangeStateAsync(IncidentState.Clos, "Incident clos.");

    private async Task ChangeStateAsync(IncidentState state, string message)
    {
        if (Selected is null) return;
        var id = Selected.Id;
        var note = string.IsNullOrWhiteSpace(NoteText) ? null : NoteText.Trim();
        try
        {
            await _store.UpdateStateAsync(id, state, note);
            await ReloadAsync(id);
            Feedback = message;
        }
        catch (Exception ex) { Feedback = "Échec : " + ex.Message; }
    }

    [RelayCommand]
    private void Export()
    {
        if (Selected is null) return;
        var name = $"incident_{Selected.Id.ToString("N")[..8]}";
        var file = _dialogs.PickSaveFile(name, "Rapport HTML (*.html)|*.html|Fichier texte (*.txt)|*.txt");
        if (file is null) return;
        try
        {
            var incident = Selected.Incident with { Note = string.IsNullOrWhiteSpace(NoteText) ? Selected.Incident.Note : NoteText.Trim() };
            var content = file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)
                ? IncidentReport.ToText(incident) : IncidentReport.ToHtml(incident);
            File.WriteAllText(file, content, new UTF8Encoding(true));
            Feedback = "Rapport exporté : " + file;
        }
        catch (Exception ex) { Feedback = "Export impossible : " + ex.Message; }
    }

    private void OnStoreChanged(object? sender, EventArgs e) => UiThread.Run(() => _ = ReloadAsync(null));
    public void Dispose() => _store.Changed -= OnStoreChanged;
}
