using System.Globalization;
using System.Windows;
using System.Windows.Markup;
using Antivirus.Core;
using Antivirus.Protection;
using Antivirus.Services;
using Antivirus.Signatures.Database;
using Antivirus.Signatures.Engine;
using Antivirus.Signatures.Hashing;
using Antivirus.Signatures.Heuristics;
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

        // Protection en temps réel : démarre avec l'application (surveille Téléchargements et Bureau).
        _provider.GetRequiredService<IFileMonitor>().Start();
    }

    private static IServiceCollection ConfigureServices()
    {
        var s = new ServiceCollection();

        // ============================================================================
        //  SEUL ENDROIT où les services réels (et le dernier mock) sont nommés.
        //  Aucun ViewModel n'est modifié : ils ne connaissent que les interfaces du Core.
        // ============================================================================
        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AntivirusAI");
        Directory.CreateDirectory(dataDir);

        // --- Dev 1 : moteur de signatures + heuristique -------------------------------------------------
        // Les moteurs reçoivent un relais d'événements : le collecteur du miniSOC (Dev 5) n'existe
        // qu'après la création du conteneur de services, qui lui-même a besoin du moteur.
        var eventRelay = new ForwardingEventSink();
        var signatureStore = new SignatureStore(Path.Combine(dataDir, "signatures.db"));
        // Task.Run : évite tout blocage du thread d'interface pendant l'ouverture de la base SQLite.
        Task.Run(() => signatureStore.InitializeAsync()).GetAwaiter().GetResult();

        var hasher = new Sha256FileHasher();
        ISignatureEngine signatureEngine = new CompositeSignatureEngine(
            new SignatureEngine(signatureStore, hasher, eventRelay),
            new HeuristicEngine(hasher, eventRelay));

        // --- Dev 5 : orchestrateur, journal miniSOC, incidents, historique ------------------------------
        // Pas de moteur IA réel pour l'instant (Dev 2) : l'orchestrateur travaille en « mode dégradé ».
        var services = new AntivirusServicesContainer(signatureEngine, aiEngine: null, dataDirectory: dataDir);
        eventRelay.Target = services.EventSink;

        // --- Dev 3 : quarantaine chiffrée et surveillance temps réel ------------------------------------
        var encryptedQuarantine = new EncryptedQuarantineManager(
            Path.Combine(dataDir, "Quarantine"), new DpapiQuarantineKeyProvider());
        var quarantine = new HistoryAwareQuarantineManager(encryptedQuarantine, services.HistoryStore);

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var monitor = new FileMonitor(
            signatureEngine, quarantine, services.EventSink,
            folders: new[] { Path.Combine(userProfile, "Downloads"), Path.Combine(userProfile, "Desktop") });

        // Une alerte temps réel est inscrite dans l'historique des menaces. Seule une signature connue
        // peut produire le niveau « Critique » : on s'en sert pour compter les détections par signature.
        monitor.AlertRaised += async (_, alert) =>
        {
            try
            {
                await services.HistoryStore.RecordThreatAsync(
                    alert, fromSignature: alert.Level == ThreatLevel.Critique, fromAi: false);
            }
            catch
            {
                // L'historique ne doit jamais faire planter la surveillance.
            }
        };

        s.AddSingleton<ISignatureEngine>(signatureEngine);
        s.AddSingleton<IScanOrchestrator>(new RecordingScanOrchestrator(services.Orchestrator, services.HistoryStore));
        s.AddSingleton<IFileMonitor>(_ => monitor);
        s.AddSingleton<IQuarantineManager>(quarantine);
        s.AddSingleton<IUpdateService>(new SignatureDatabaseUpdateService(
            signatureStore,
            Path.Combine(dataDir, "signatures.db"),
            Path.Combine(dataDir, "signatures.txt"),
            services.EventSink));
        s.AddSingleton<IScanHistory>(services.History);
        s.AddSingleton<ISecurityEventSink>(services.EventSink);
        s.AddSingleton<ICorrelationEngine>(services.Correlation);
        s.AddSingleton<IIncidentStore>(services.IncidentStore);

        // Encore simulé : la page « Moteur IA » affiche des valeurs fictives clairement signalées
        // tant que le Dev 2 n'a pas livré le vrai modèle.
        s.AddSingleton<IAiEngine, MockAiEngine>();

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
