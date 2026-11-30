using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Antivirus.UI.ViewModels;

public partial class ThreatsViewModel : ObservableObject, IDisposable
{
    private readonly IScanHistory _history;
    private readonly IQuarantineManager _quarantine;
    private readonly IFileMonitor _monitor;

    public ThreatsViewModel(IScanHistory history, IQuarantineManager quarantine, IFileMonitor monitor)
    {
        _history = history; _quarantine = quarantine; _monitor = monitor;
        _monitor.AlertRaised += OnAlert;
        _ = LoadAsync();
    }

    public ObservableCollection<AlertItemViewModel> Items { get; } = new();

    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private bool _isEmpty;

    private async Task LoadAsync()
    {
        try
        {
            foreach (var t in (await _history.GetThreatsAsync()).OrderByDescending(a => a.DetectedAt))
                Items.Add(new AlertItemViewModel(t, _quarantine));
            UpdateSummary();
        }
        catch (Exception ex) { Summary = "Erreur de chargement : " + ex.Message; }
    }

    private void UpdateSummary()
    {
        IsEmpty = Items.Count == 0;
        Summary = $"{Items.Count} menace(s) détectée(s)";
    }

    private void OnAlert(object? sender, ThreatAlert alert) => UiThread.Run(() =>
    {
        Items.Insert(0, new AlertItemViewModel(alert, _quarantine));
        UpdateSummary();
    });

    public void Dispose() => _monitor.AlertRaised -= OnAlert;
}
