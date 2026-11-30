using System.Collections.ObjectModel;
using Antivirus.Core;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Antivirus.UI.ViewModels;

public partial class HistoryViewModel : ObservableObject
{
    public HistoryViewModel(IScanHistory history) => _ = LoadAsync(history);

    public ObservableCollection<ScanRecordRow> Items { get; } = new();

    [ObservableProperty] private string _summary = "";

    private async Task LoadAsync(IScanHistory history)
    {
        try
        {
            foreach (var s in await history.GetScansAsync(100)) Items.Add(new ScanRecordRow(s));
            Summary = $"{Items.Count} analyse(s) enregistrée(s)";
        }
        catch (Exception ex) { Summary = "Erreur de chargement : " + ex.Message; }
    }
}
