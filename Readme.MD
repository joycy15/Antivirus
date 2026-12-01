# AIShield — module 4 : Antivirus.UI (WPF)

Projet du membre 4 (branche `feature/ui`, dossier `src/Antivirus.UI/**`).
L'application démarre **entièrement sur des mocks** : aucun autre module n'est nécessaire.

## Lancer
Prérequis : Windows 10/11, SDK .NET 10, Visual Studio 2022 (17.14+) ou 2026.

    dotnet run --project src/Antivirus.UI

ou ouvrir `Antivirus.sln` et lancer `Antivirus.UI`.

## Structure
    src/Antivirus.Core/     ⚠ version TEMPORAIRE des contrats (section 6 du cahier). À remplacer par le vrai Core.
    src/Antivirus.UI/
      App.xaml(.cs)         injection de dépendances : SEUL endroit où les mocks sont nommés
      MainWindow.xaml       menu latéral (10 pages) + ContentControl
      Themes/               Colors.xaml, Styles.xaml (thème sombre)
      ViewModels/           un ViewModel par page (CommunityToolkit.Mvvm)
      Views/                une vue par ViewModel (liées par DataTemplate dans App.xaml)
      Services/             navigation, boîtes de dialogue, export de rapport d'incident
      Converters/           niveau de menace -> couleur / libellé, booléens
      Mocks/                un mock par interface de Core

## Les 10 pages
Tableau de bord · Analyse rapide · Analyse complète · Analyse personnalisée · Protection en temps réel ·
Menaces détectées · Quarantaine · Historique · Moteur IA · Incidents

## Passer des mocks aux vrais services (étape 9)
Dans `App.xaml.cs > ConfigureServices`, remplacer par ligne, par exemple :

    s.AddSingleton<IScanOrchestrator, ScanOrchestrator>();   // au lieu de MockScanOrchestrator

Aucun ViewModel ne change. Ajouter la référence de projet vers `Antivirus.Services` etc. uniquement
si l'équipe décide que l'UI assemble les modules (cahier, section 6 : UI et Services).

## Ce qu'il faut valider avec l'équipe (Pull Request sur Core)
Le cahier ne détaille pas les signatures de méthodes. Ce projet suppose, en plus du tableau de la section 6 :
`AiModelInfo` (version, métriques, matrice de confusion), `ThreatAlert`, `QuarantineItem`, `ScanProgress`,
`ScanSummary`, `ScanRecord`, `HistoryStats`, `EngineActivity`, `IFileMonitor.AlertRaised`,
`IQuarantineManager.Changed`, `IIncidentStore.UpdateStateAsync`. Voir `src/Antivirus.Core/`.
Si le vrai Core diffère, adapte les mocks et les ViewModels concernés.

## Git
    git checkout -b feature/ui
    git add src/Antivirus.UI && git commit -m "feat: interface WPF avec mocks"
