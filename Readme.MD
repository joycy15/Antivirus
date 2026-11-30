# Antivirus intelligent : IA intégrée et miniSOC

Prototype pédagogique et défensif d'un antivirus pour Windows, développé en C# (.NET 10) par une équipe de 5 étudiants. Il combine un moteur de détection classique, un modèle de Machine Learning réellement entraîné et un miniSOC local qui relie les événements de sécurité en incidents compréhensibles.

> **Important** : ce projet est un prototype d'apprentissage. Il ne remplace pas un antivirus professionnel (pas de pilote noyau) et une prédiction de l'IA est une estimation, jamais une preuve de malveillance.

## Fonctionnalités visées

**Moteur antivirus**

- Calcul d'empreintes SHA-256 et comparaison avec une base de signatures SQLite.
- Détection de motifs suspects et analyse heuristique.
- Niveau de risque : faible, moyen, élevé ou critique.
- Surveillance en temps réel de dossiers configurés (`FileSystemWatcher`).
- Quarantaine chiffrée en AES, avec restauration contrôlée et suppression définitive.

**IA intégrée**

- Extraction de caractéristiques des exécutables Windows (en-têtes PE, sections, imports, entropie de Shannon).
- Modèle ML.NET (LightGBM) entraîné et évalué : précision, rappel, F1-score, matrice de confusion.
- Score de probabilité de menace et explication des caractéristiques les plus influentes.

**miniSOC**

- Journal d'événements de sécurité (SQLite).
- Règles de corrélation qui regroupent des événements liés en incidents.
- Page Incidents avec chronologie, preuves et actions (quarantaine, clôture, rapport).

**Interface WPF**

- Thème sombre, entièrement en français, dix pages : tableau de bord, analyse rapide, complète et personnalisée, protection en temps réel, menaces détectées, quarantaine, historique, informations sur le moteur IA, incidents.

## État d'avancement

| Module | Responsable | État |
| --- | --- | --- |
| `Antivirus.Core` (contrats) | Toute l'équipe | À démarrer |
| `Antivirus.Signatures` | Développeur 1 | À démarrer |
| `Antivirus.AI` | Développeur 2 | À démarrer |
| `Antivirus.Protection` | Développeur 3 | À démarrer |
| `Antivirus.UI` | Développeur 4 | À démarrer |
| `Antivirus.Services` et `Antivirus.Tests` | Développeur 5 | À démarrer |

Ce tableau est à mettre à jour au fur et à mesure de l'avancement.

## Architecture

Chaque module ne dépend que de `Antivirus.Core`, qui ne contient que des interfaces, des objets de données, des énumérations et des événements. Il n'y a donc aucune dépendance circulaire et chacun peut travailler seul avec des mocks.

```
 Signatures      IA        Protection
     │           │             │
     └───────────┼─────────────┘
                 ▼
          Antivirus.Core        (contrats, événements, résultats)
                 ▲
     ┌───────────┴───────────┐
 Services (orchestrateur     Interface WPF
 + miniSOC)
```

## Structure cible du dépôt

```
Antivirus.sln
src/
  Antivirus.Core/          contrats partagés
  Antivirus.Signatures/    signatures, heuristique
  Antivirus.AI/            modèle ML.NET
  Antivirus.Protection/    temps réel, quarantaine
  Antivirus.Services/      orchestrateur, miniSOC, mises à jour
  Antivirus.UI/            interface WPF
tests/
  Antivirus.Tests/         tests unitaires et d'intégration
models/                    modèles ML entraînés
data/                      jeux de données (documentés)
docs/                      documentation
```

Cette structure est la cible : elle sera créée progressivement.

## Technologies

- C# et .NET 10
- WPF, MVVM (CommunityToolkit.Mvvm), injection de dépendances (Microsoft.Extensions.DependencyInjection)
- SQLite avec Entity Framework Core
- ML.NET et LightGBM
- Serilog

## Prérequis

- Windows 10 ou 11
- SDK .NET 10
- Un IDE compatible .NET 10 (Visual Studio ou Rider)
- Git

## Démarrage rapide

Ces commandes fonctionneront une fois la solution `Antivirus.sln` créée :

```bash
git clone https://github.com/joycy15/Antivirus.git
cd Antivirus
dotnet build Antivirus.sln
dotnet test
dotnet run --project src/Antivirus.UI
```

## Équipe et répartition

| Développeur | Module | Branche |
| --- | --- | --- |
| 1 (Joyce) | Signatures et heuristique | `joyce` (puis `feature/signatures`) |
| 2 (Apostel)| Intelligence artificielle | `feature/ai-engine` |
| 3 (Layelle)| Protection et quarantaine | `feature/protection` |
| 4 (Travis)| Interface graphique | `feature/ui` |
| 5 (William)| Orchestration, miniSOC et tests | `feature/services-tests` |

Les noms des autres membres sont à compléter.

## Organisation Git

- `main` : version stable, jamais de commit direct.
- `develop` : intégration des modules.
- Une branche par développeur ; chacun ne modifie que les fichiers de son module.
- `Antivirus.Core` ne se modifie qu'après validation des 5 membres.
- Toute Pull Request vers `develop` est relue par au moins un autre membre, et `dotnet build` et `dotnet test` doivent passer.
- Messages de commit : `type: description courte`, avec les types `feat`, `fix`, `docs`, `test` et `refactor`.

## Sécurité et éthique

- Le projet est strictement défensif et pédagogique.
- Aucun vrai malware n'est utilisé pour les tests : seuls le fichier de test standard EICAR, des fichiers synthétiques et des jeux de données obtenus légalement pour la recherche sont autorisés.
- Aucune furtivité, aucune persistance cachée, aucune désactivation de Windows Defender, aucune modification non autorisée du système.
- Les fichiers système critiques ne sont jamais supprimés ni modifiés automatiquement.

## Limites connues

- Application en espace utilisateur : pas de protection au niveau du noyau.
- `FileSystemWatcher` peut manquer des événements et ne bloque pas l'exécution d'un fichier.
- La qualité de l'IA dépend du jeu de données d'entraînement, dont les limites sont documentées.
- Le miniSOC est local et mono-machine ; il s'inspire des SIEM et XDR sans en avoir la portée.

## Licence

À définir par l'équipe.
