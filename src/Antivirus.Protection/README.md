# Antivirus.Protection

Module autonome de surveillance temps réel et quarantaine pour le lot « développeur 3 ».

## Fonctions

- `FileMonitor` surveille les dossiers configurés avec `FileSystemWatcher`, regroupe les événements rapprochés (anti-rebond), puis analyse chaque version stable une seule fois. Une empreinte inchangée n'est pas rescannée.
- `MockScanner` reconnaît le fichier de test EICAR inerte et calcule son SHA-256 en flux. Il ne détecte aucun malware réel.
- `EncryptedQuarantineManager` chiffre le contenu avec AES-256-GCM, conserve les métadonnées et l'empreinte, puis exige une vérification d'empreinte réussie avant restauration.
- `ProtectionActions` expose les opérations utilisateur explicites de quarantaine, restauration et suppression définitive et émet les événements correspondants.
- `SystemPathGuard` refuse les chemins Windows, Program Files et les chemins supplémentaires configurés.

## Intégration avec Antivirus.Core

Le module référence maintenant `Antivirus.Core` pour `IScanner`, `IFileMonitor`, `IQuarantineManager`, `ISecurityEventSink`, `SecurityEvent`, `ScanResult`, `ThreatLevel`, `Evidence` et `ThreatAlert`. Cette première version de Core doit encore être relue et validée par l'équipe avant intégration dans la branche commune.

## Clé de chiffrement

`DpapiQuarantineKeyProvider` protège la clé AES-256 avec DPAPI pour l'utilisateur Windows courant et ne stocke sur disque que la forme chiffrée. Le module n'écrit jamais la clé en clair dans le dépôt ou les journaux. Les journaux ne contiennent que les métadonnées de quarantaine et les empreintes. Les applications hôtes peuvent injecter un autre `IQuarantineKeyProvider` si leur politique de stockage l'exige.

## Limites

`FileSystemWatcher` s'exécute en espace utilisateur, peut perdre des événements et n'empêche pas l'exécution d'un fichier. Le scanner fourni est un mock pédagogique limité à EICAR. La surveillance n'est pas une protection antivirus complète.
