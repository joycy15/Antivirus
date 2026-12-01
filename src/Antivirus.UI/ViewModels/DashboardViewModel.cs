using System.Collections.ObjectModel;
using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Antivirus.UI.ViewModels;

public partial class DashboardViewModel : ObservableObject, IDisposable
{
    private const int MaxAlerts = 6;
    private readonly IScanHistory _history;
    private readonly IQuarantineManager _quarantine;
    private readonly IFileMonitor _monitor;
    private readonly IUpdateService _update;
    private readonly IAiEngine _ai;
    private readonly INavigationService _nav;

    public DashboardViewModel(IScanHistory history, IQuarantineManager quarantine, IFileMonitor monitor,
        IUpdateService update, IAiEngine ai, INavigationService nav)
    {
        _history = history; _quarantine = quarantine; _monitor = monitor;
        _update = update; _ai = ai; _nav = nav;

        _monitor.AlertRaised += OnAlert;
        _monitor.StateChanged += OnServiceChanged;
        _quarantine.Changed += OnServiceChanged;
        _ = LoadAsync();
    }

    public ObservableCollection<AlertItemViewModel> Alerts { get; } = new();
    public ObservableCollection<ScanRecordRow> History { get; } = new();

    [ObservableProperty] private IReadOnlyList<double> _signatureBars = Array.Empty<double>();
    [ObservableProperty] private IReadOnlyList<double> _aiBars = Array.Empty<double>();
    [ObservableProperty] private string _signatureSummary = "";
    [ObservableProperty] private string _aiSummary = "";

    [ObservableProperty] private bool _isProtected = true;
    [ObservableProperty] private string _statusPill = "Protégé";
    [ObservableProperty] private string _statusTitle = "Protection active";
    [ObservableProperty] private string _statusSubtitle = "";
    [ObservableProperty] private string _realtimeLabel = "Active";
    [ObservableProperty] private string _signatureLabel = "—";
    [ObservableProperty] private string _aiLabel = "—";

    [ObservableProperty] private string _totalFiles = "—";
    [ObservableProperty] private string _threats = "—";
    [ObservableProperty] private string _threatsDetail = "";
    [ObservableProperty] private string _quarantineCount = "—";
    [ObservableProperty] private string _lastScanTime = "—";
    [ObservableProperty] private string _lastScanLabel = "";
    [ObservableProperty] private string _subtitle = "";

    [RelayCommand] private void QuickScan() => _nav.Navigate("quick", true);
    [RelayCommand] private void CustomScan() => _nav.Navigate("custom");

    private async Task LoadAsync()
    {
        try
        {
            var threats = await _history.GetThreatsAsync();
            foreach (var t in threats.OrderByDescending(a => a.DetectedAt).Take(MaxAlerts))
                Alerts.Add(new AlertItemViewModel(t, _quarantine));

            foreach (var s in await _history.GetScansAsync(4)) History.Add(new ScanRecordRow(s));

            var activity = await _history.GetActivityAsync();
            SignatureBars = Scale(activity.SignatureCounts);
            AiBars = Scale(activity.AiCounts);
            SignatureSummary = $"{activity.SignatureMatches} correspondances";
            AiSummary = $"{activity.AiFlagged} fichiers signalés";

            await RefreshStatsAsync();
        }
        catch (Exception ex)
        {
            StatusSubtitle = "Erreur de chargement : " + ex.Message;
        }
    }

    private async Task RefreshStatsAsync()
    {
        try
        {
            var stats = await _history.GetStatsAsync();
            var items = await _quarantine.ListAsync();

            TotalFiles = Formatters.Number(stats.TotalFilesScanned);
            Threats = stats.ThreatsDetected.ToString();
            ThreatsDetail = $"dont {stats.PendingThreats} en attente de décision";
            QuarantineCount = items.Count.ToString();

            if (stats.LastScanAt is { } lastRaw)
            {
                // Les services horodatent en UTC : on affiche l'heure locale.
                var last = Formatters.ToLocal(lastRaw);
                var type = Formatters.ScanTypeLabel(stats.LastScanType ?? ScanType.Rapide);
                LastScanTime = last.ToString("HH:mm");
                LastScanLabel = $"{type} · {Formatters.DayWord(last)}";
                Subtitle = $"Dernière analyse : {Formatters.DayWord(last)} à {last:HH:mm} · {type}";
            }
            else
            {
                LastScanTime = "—";
                LastScanLabel = "Aucune analyse";
                Subtitle = "Aucune analyse effectuée";
            }

            var pending = stats.PendingThreats;
            IsProtected = _monitor.IsRunning;
            StatusPill = IsProtected ? "Protégé" : "Non protégé";
            StatusTitle = IsProtected ? "Protection active" : "Protection désactivée";
            StatusSubtitle = pending > 0
                ? $"{pending} alerte{(pending > 1 ? "s" : "")} attend{(pending > 1 ? "ent" : "")} votre décision."
                : "Aucune alerte en attente.";
            RealtimeLabel = IsProtected ? "Active" : "Inactive";
            SignatureLabel = _update.SignaturesDate is { } d
                ? $"Base du {Formatters.ToLocal(d).ToString("d MMM yyyy", Formatters.Fr)}"
                : "Base absente";
            AiLabel = _ai.GetModelInfo().IsLoaded ? "Modèle chargé" : "Indisponible (mode dégradé)";
        }
        catch (Exception ex)
        {
            StatusSubtitle = "Erreur de mise à jour : " + ex.Message;
        }
    }

    private void OnAlert(object? sender, ThreatAlert alert) => UiThread.Run(() =>
    {
        Alerts.Insert(0, new AlertItemViewModel(alert, _quarantine));
        while (Alerts.Count > MaxAlerts) Alerts.RemoveAt(Alerts.Count - 1);
        _ = RefreshStatsAsync();
    });

    private void OnServiceChanged(object? sender, EventArgs e) => UiThread.Run(() => _ = RefreshStatsAsync());

    private static IReadOnlyList<double> Scale(IReadOnlyList<int> values)
    {
        var max = Math.Max(1, values.Count == 0 ? 1 : values.Max());
        return values.Select(v => Math.Max(4.0, v * 52.0 / max)).ToList();
    }

    public void Dispose()
    {
        _monitor.AlertRaised -= OnAlert;
        _monitor.StateChanged -= OnServiceChanged;
        _quarantine.Changed -= OnServiceChanged;
    }
}
