using Antivirus.Core;
using Antivirus.UI.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.DependencyInjection;

namespace Antivirus.UI.ViewModels;

public partial class NavItem : ObservableObject
{
    public NavItem(string key, string label, string icon) { Key = key; Label = label; Icon = icon; }
    public string Key { get; }
    public string Label { get; }
    public string Icon { get; }

    [ObservableProperty]
    private bool _isActive;
}

public partial class MainViewModel : ObservableObject
{
    private readonly IServiceProvider _sp;

    public MainViewModel(IServiceProvider sp, INavigationService nav, IAiEngine ai)
    {
        _sp = sp;

        // Icônes : police "Segoe MDL2 Assets" (Windows 10/11). Change les codes \uXXXX si une icône ne s'affiche pas.
        NavItems = new[]
        {
            new NavItem("dashboard", "Tableau de bord", "\uE80F"),
            new NavItem("quick", "Analyse rapide", "\uE945"),
            new NavItem("full", "Analyse complète", "\uE721"),
            new NavItem("custom", "Analyse personnalisée", "\uE713"),
            new NavItem("protection", "Protection en temps réel", "\uEA18"),
            new NavItem("threats", "Menaces détectées", "\uE7BA"),
            new NavItem("quarantine", "Quarantaine", "\uE72E"),
            new NavItem("history", "Historique", "\uE81C"),
            new NavItem("ai", "Moteur IA", "\uE9D9"),
            new NavItem("incidents", "Incidents", "\uE8FD"),
        };

        var info = ai.GetModelInfo();
        ModelLabel = info.IsLoaded ? "Modèle chargé" : "Modèle indisponible";
        ModelVersion = $"{info.Name} · {info.Version}";

        nav.NavigationRequested += Show;
        Show("dashboard", false);
    }

    public IReadOnlyList<NavItem> NavItems { get; }
    public string ModelLabel { get; }
    public string ModelVersion { get; }

    [ObservableProperty]
    private ObservableObject? _current;

    [RelayCommand]
    private void Navigate(string key) => Show(key, false);

    private void Show(string key, bool autoStart)
    {
        ObservableObject? vm = key switch
        {
            "dashboard" => _sp.GetRequiredService<DashboardViewModel>(),
            "quick" => _sp.GetRequiredService<QuickScanViewModel>(),
            "full" => _sp.GetRequiredService<FullScanViewModel>(),
            "custom" => _sp.GetRequiredService<CustomScanViewModel>(),
            "protection" => _sp.GetRequiredService<ProtectionViewModel>(),
            "threats" => _sp.GetRequiredService<ThreatsViewModel>(),
            "quarantine" => _sp.GetRequiredService<QuarantineViewModel>(),
            "history" => _sp.GetRequiredService<HistoryViewModel>(),
            "ai" => _sp.GetRequiredService<AiEngineViewModel>(),
            "incidents" => _sp.GetRequiredService<IncidentsViewModel>(),
            _ => null
        };
        if (vm is null) return;

        if (Current is IDisposable old) old.Dispose();   // se désabonne des événements des services
        Current = vm;
        foreach (var item in NavItems) item.IsActive = item.Key == key;

        if (autoStart && vm is ScanViewModel scan && scan.StartCommand.CanExecute(null))
            scan.StartCommand.Execute(null);
    }
}
