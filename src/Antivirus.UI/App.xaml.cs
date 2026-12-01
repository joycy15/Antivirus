using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using Antivirus.Core;
using Antivirus.UI.Mocks;
using Antivirus.UI.Services;
using Antivirus.UI.ViewModels;
using Microsoft.Extensions.DependencyInjection;

namespace Antivirus.UI;

public partial class App : Application
{
    private ServiceProvider? _provider;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var fr = new CultureInfo("fr-FR");
        CultureInfo.DefaultThreadCurrentCulture = fr;
        CultureInfo.DefaultThreadCurrentUICulture = fr;
        FrameworkElement.LanguageProperty.OverrideMetadata(
            typeof(FrameworkElement), new FrameworkPropertyMetadata(XmlLanguage.GetLanguage(fr.IetfLanguageTag)));

        _provider = ConfigureServices().BuildServiceProvider();
        _provider.GetRequiredService<MainWindow>().Show();
    }

    private static IServiceCollection ConfigureServices()
    {
        var s = new ServiceCollection();

        // ============================================================================
        //  SEUL ENDROIT où les mocks sont nommés (étape 9 : remplacer par les vrais
        //  services, par ex. s.AddSingleton<IScanOrchestrator, ScanOrchestrator>();).
        //  Aucun ViewModel n'est modifié.
        // ============================================================================
        s.AddSingleton<ISignatureEngine, MockSignatureEngine>();
        s.AddSingleton<IAiEngine, MockAiEngine>();
        s.AddSingleton<IScanOrchestrator, MockScanOrchestrator>();
        s.AddSingleton<IFileMonitor, MockFileMonitor>();
        s.AddSingleton<IQuarantineManager, MockQuarantineManager>();
        s.AddSingleton<IUpdateService, MockUpdateService>();
        s.AddSingleton<IScanHistory, MockScanHistory>();
        s.AddSingleton<ISecurityEventSink, MockSecurityEventSink>();
        s.AddSingleton<ICorrelationEngine, MockCorrelationEngine>();
        s.AddSingleton<IIncidentStore, MockIncidentStore>();

        // Services propres à l'interface
        s.AddSingleton<INavigationService, NavigationService>();
        s.AddSingleton<IDialogService, DialogService>();

        // ViewModels
        s.AddSingleton<MainViewModel>();
        s.AddTransient<DashboardViewModel>();
        s.AddTransient<QuickScanViewModel>();
        s.AddTransient<FullScanViewModel>();
        s.AddTransient<CustomScanViewModel>();
        s.AddTransient<ProtectionViewModel>();
        s.AddTransient<ThreatsViewModel>();
        s.AddTransient<QuarantineViewModel>();
        s.AddTransient<HistoryViewModel>();
        s.AddTransient<AiEngineViewModel>();
        s.AddTransient<IncidentsViewModel>();

        s.AddSingleton<MainWindow>();
        return s;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _provider?.Dispose();
        base.OnExit(e);
    }
}
