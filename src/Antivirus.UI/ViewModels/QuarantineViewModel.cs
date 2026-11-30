using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

public partial class QuarantineViewModel : ObservableObject, IDisposable
{
    private readonly IQuarantineManager _quarantine;
    private readonly IDialogService _dialogs;

    public QuarantineViewModel(IQuarantineManager quarantine, IDialogService dialogs)
    {
        _quarantine = quarantine;
        _dialogs = dialogs;
        _quarantine.Changed += OnChanged;
        _ = ReloadAsync();
    }

    public ObservableCollection<QuarantineRow> Items { get; } = new();

    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private bool _isEmpty;
    [ObservableProperty] private string _feedback = "";

    private async Task ReloadAsync()
    {
        try
        {
            var list = await _quarantine.ListAsync();
            Items.Clear();
            foreach (var i in list.OrderByDescending(x => x.QuarantinedAt)) Items.Add(new QuarantineRow(i));
            IsEmpty = Items.Count == 0;
            Summary = $"{Items.Count} élément(s) isolé(s), chiffrés en AES-256";
        }
        catch (Exception ex) { Summary = "Erreur de chargement : " + ex.Message; }
    }

    [RelayCommand]
    private async Task RestoreAsync(QuarantineRow? row)
    {
        if (row is null) return;
        var warning = row.Level == ThreatLevel.Critique
            ? "\n\n⚠ Ce fichier est classé CRITIQUE. Le restaurer est risqué."
            : "";
        if (!_dialogs.Confirm("Restaurer le fichier",
                $"Restaurer « {row.FileName} » à son emplacement d'origine ?{warning}")) return;
        await RunAsync(() => _quarantine.RestoreAsync(row.Item.Id), $"« {row.FileName} » a été restauré.");
    }

    [RelayCommand]
    private async Task DeleteAsync(QuarantineRow? row)
    {
        if (row is null) return;
        if (!_dialogs.Confirm("Suppression définitive",
                $"Supprimer définitivement « {row.FileName} » ?\nCette action est irréversible.")) return;
        await RunAsync(() => _quarantine.DeleteAsync(row.Item.Id), $"« {row.FileName} » a été supprimé.");
    }

    private async Task RunAsync(Func<Task> action, string success)
    {
        try { await action(); Feedback = success; }
        catch (Exception ex) { Feedback = "Opération refusée : " + ex.Message; }
        await ReloadAsync();
    }

    private void OnChanged(object? sender, EventArgs e) => UiThread.Run(() => _ = ReloadAsync());
    public void Dispose() => _quarantine.Changed -= OnChanged;
}
