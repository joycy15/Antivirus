using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Channels;
using Antivirus.Core;

namespace Antivirus.Protection;

/// <summary>
/// Surveillance par FileSystemWatcher avec anti-rebond et file unique d'analyse.
/// Implémente le contrat commun <see cref="IFileMonitor"/> (Start/Stop/AddFolder/RemoveFolder).
/// Par défaut, une menace est signalée à l'utilisateur sans être déplacée : la mise en quarantaine
/// automatique est une option (<c>autoQuarantine</c>), car une heuristique peut se tromper.
/// </summary>
public sealed class FileMonitor : IFileMonitor, IDisposable
{
    private const string EventCreated = "FichierCree";
    private const string EventModified = "FichierModifie";
    private const string EventQuarantined = "FichierMisEnQuarantaine";

    private readonly IScanner _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly ISecurityEventSink _eventSink;
    private readonly SystemPathGuard _pathGuard;
    private readonly TimeSpan _debounce;
    private readonly bool _autoQuarantine;

    private readonly object _sync = new();
    private readonly List<string> _folders = new();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, CancellationTokenSource> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _queuedOrRunning = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _lastScannedHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _pendingTypes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _queuedTypes = new(StringComparer.OrdinalIgnoreCase);

    private Channel<string> _queue = Channel.CreateUnbounded<string>(new UnboundedChannelOptions { SingleReader = true });
    private CancellationTokenSource? _lifetime;
    private Task? _worker;

    public FileMonitor(
        IScanner scanner,
        IQuarantineManager quarantine,
        ISecurityEventSink eventSink,
        IEnumerable<string>? folders = null,
        SystemPathGuard? pathGuard = null,
        TimeSpan? debounce = null,
        bool autoQuarantine = false)
    {
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _quarantine = quarantine ?? throw new ArgumentNullException(nameof(quarantine));
        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));
        _pathGuard = pathGuard ?? new SystemPathGuard();
        _debounce = debounce ?? TimeSpan.FromMilliseconds(500);
        _autoQuarantine = autoQuarantine;
        if (_debounce < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(debounce));

        if (folders is not null)
        {
            foreach (string folder in folders)
            {
                string fullPath = Path.GetFullPath(folder);
                if (!_folders.Contains(fullPath, StringComparer.OrdinalIgnoreCase)) _folders.Add(fullPath);
            }
        }
    }

    public bool IsRunning
    {
        get { lock (_sync) { return _lifetime is not null; } }
    }

    public IReadOnlyList<string> WatchedFolders
    {
        get { lock (_sync) { return _folders.ToList(); } }
    }

    public event EventHandler<ThreatAlert>? AlertRaised;

    public event EventHandler? StateChanged;

    public void Start()
    {
        lock (_sync)
        {
            if (_lifetime is not null) return;

            _queue = Channel.CreateUnbounded<string>(new UnboundedChannelOptions { SingleReader = true });
            _lifetime = new CancellationTokenSource();
            CancellationToken token = _lifetime.Token;
            Channel<string> queue = _queue;
            _worker = Task.Run(() => ProcessQueueAsync(queue, token), CancellationToken.None);

            foreach (string folder in _folders) TryWatch(folder);
        }

        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void Stop()
    {
        CancellationTokenSource? lifetime;
        Task? worker;

        lock (_sync)
        {
            if (_lifetime is null) return;

            foreach (FileSystemWatcher watcher in _watchers.Values)
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }

            _watchers.Clear();
            _queue.Writer.TryComplete();
            lifetime = _lifetime;
            worker = _worker;
            _lifetime = null;
            _worker = null;
        }

        lifetime.Cancel();
        foreach (CancellationTokenSource cts in _pending.Values) cts.Cancel();

        try { worker?.Wait(TimeSpan.FromSeconds(3)); }
        catch (AggregateException) { /* annulation attendue du worker */ }

        _pending.Clear();
        _queuedOrRunning.Clear();
        _lastScannedHashes.Clear();
        _pendingTypes.Clear();
        _queuedTypes.Clear();
        lifetime.Dispose();

        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void AddFolder(string folder)
    {
        string fullPath = Path.GetFullPath(folder);
        lock (_sync)
        {
            if (_folders.Contains(fullPath, StringComparer.OrdinalIgnoreCase)) return;
            _folders.Add(fullPath);
            if (_lifetime is not null) TryWatch(fullPath);
        }

        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void RemoveFolder(string folder)
    {
        string fullPath = Path.GetFullPath(folder);
        lock (_sync)
        {
            _folders.RemoveAll(f => string.Equals(f, fullPath, StringComparison.OrdinalIgnoreCase));
            if (_watchers.Remove(fullPath, out FileSystemWatcher? watcher))
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
        }

        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void Dispose() => Stop();

    /// <summary>Crée le watcher d'un dossier (à appeler sous verrou). Un dossier absent est signalé, pas fatal.</summary>
    private void TryWatch(string folder)
    {
        if (_watchers.ContainsKey(folder)) return;

        if (!Directory.Exists(folder))
        {
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "DossierIntrouvable",
                ThreatLevel.Moyen, folder, $"Dossier surveillé introuvable : {folder}"));
            return;
        }

        var watcher = new FileSystemWatcher(folder)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            InternalBufferSize = 32 * 1024,
            EnableRaisingEvents = false
        };
        watcher.Created += OnCreated;
        watcher.Changed += OnChanged;
        watcher.Renamed += OnRenamed;
        watcher.Error += OnError;
        _watchers[folder] = watcher;
        watcher.EnableRaisingEvents = true;
    }

    private void OnCreated(object sender, FileSystemEventArgs e) => Schedule(e.FullPath, EventCreated);

    private void OnChanged(object sender, FileSystemEventArgs e) => Schedule(e.FullPath, EventModified);

    private void OnRenamed(object sender, RenamedEventArgs e) => Schedule(e.FullPath, EventCreated);

    private void OnError(object sender, ErrorEventArgs e)
    {
        string path = ((FileSystemWatcher)sender).Path;
        PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "SurveillanceDegradee",
            ThreatLevel.Eleve, path, $"FileSystemWatcher a perdu des événements : {e.GetException().Message}"));
    }

    private void Schedule(string path, string eventType)
    {
        if (_lifetime is null || Directory.Exists(path)) return;

        string fullPath = Path.GetFullPath(path);
        if (eventType == EventCreated) _lastScannedHashes.TryRemove(fullPath, out _);

        _pendingTypes.AddOrUpdate(fullPath, eventType, (_, previous) =>
            previous == EventCreated ? previous : eventType);

        var next = new CancellationTokenSource();
        _pending.AddOrUpdate(fullPath, next, (_, old) => { old.Cancel(); return next; });
        _ = DebounceAndQueueAsync(fullPath, eventType, next);
    }

    private async Task DebounceAndQueueAsync(string path, string type, CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(_debounce, cts.Token).ConfigureAwait(false);
            if (!File.Exists(path) || !_queuedOrRunning.TryAdd(path, 0)) return;

            if (_queue.Writer.TryWrite(path))
            {
                string coalescedType = _pendingTypes.TryRemove(path, out string? pendingType) ? pendingType : type;
                _queuedTypes[path] = coalescedType;
            }
            else
            {
                _queuedOrRunning.TryRemove(path, out _);
            }
        }
        catch (OperationCanceledException) { /* un nouvel événement a relancé l'anti-rebond */ }
        finally
        {
            if (_pending.TryGetValue(path, out CancellationTokenSource? current) && ReferenceEquals(current, cts))
            {
                _pending.TryRemove(path, out _);
            }

            cts.Dispose();
        }
    }

    private async Task ProcessQueueAsync(Channel<string> queue, CancellationToken cancellationToken)
    {
        try
        {
            await foreach (string path in queue.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                await HandleFileAsync(path, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { /* arrêt demandé */ }
    }

    private async Task HandleFileAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            if (!File.Exists(path)) return;

            string fileEventType = _queuedTypes.TryRemove(path, out string? queuedType) ? queuedType : EventModified;
            ScanResult result = await _scanner.ScanFileAsync(path, cancellationToken).ConfigureAwait(false);

            string? sha256 = result.File.Sha256;
            if (sha256 is not null
                && _lastScannedHashes.TryGetValue(path, out string? previousHash)
                && string.Equals(previousHash, sha256, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (sha256 is not null) _lastScannedHashes[path] = sha256;

            bool isThreat = IsThreat(result);
            string detail = isThreat
                ? string.Join("; ", result.Evidence.Select(x => x.Explanation))
                : "Analyse terminée : aucune menace détectée.";
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", fileEventType, result.Level, path, detail));
            if (!isThreat) return;

            bool quarantined = _autoQuarantine
                && await TryQuarantineAsync(path, result.Level, cancellationToken).ConfigureAwait(false);

            RaiseAlert(new ThreatAlert(Guid.NewGuid(), path, result.Level, detail, DateTime.Now, quarantined));
        }
        catch (UnauthorizedAccessException ex)
        {
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "ActionRefusee",
                ThreatLevel.Eleve, path, $"Action refusée : {ex.Message}"));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or InvalidOperationException)
        {
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "AnalyseDegradee",
                ThreatLevel.Moyen, path, $"Analyse incomplète; le fichier est conservé : {ex.Message}"));
        }
        finally
        {
            _queuedOrRunning.TryRemove(path, out _);
        }
    }

    private async Task<bool> TryQuarantineAsync(string path, ThreatLevel level, CancellationToken cancellationToken)
    {
        try
        {
            _pathGuard.EnsureAllowed(path, "quarantaine automatique");
            QuarantineItem item = await _quarantine.QuarantineAsync(path, level, cancellationToken).ConfigureAwait(false);
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", EventQuarantined, level, path,
                $"Fichier isolé et chiffré. Référence : {item.Id:N}. SHA-256: {item.Sha256}"));
            return true;
        }
        catch (UnauthorizedAccessException ex)
        {
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "ActionRefusee",
                ThreatLevel.Eleve, path, $"Action refusée : {ex.Message}"));
            return false;
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or InvalidOperationException)
        {
            PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "QuarantaineEchouee",
                ThreatLevel.Moyen, path, $"Mise en quarantaine impossible; le fichier est conservé : {ex.Message}"));
            return false;
        }
    }

    private void RaiseAlert(ThreatAlert alert)
    {
        if (AlertRaised is not { } handlers) return;

        foreach (EventHandler<ThreatAlert> handler in handlers.GetInvocationList())
        {
            try { handler(this, alert); }
            catch { /* Un abonné UI défaillant ne doit pas interrompre l'analyse. */ }
        }
    }

    private static bool IsThreat(ScanResult result) => result.Level >= ThreatLevel.Eleve && result.Score >= 0.5;

    private void PublishSafely(SecurityEvent securityEvent)
    {
        try { _eventSink.Emit(securityEvent); }
        catch { /* Une panne du collecteur ne doit pas arrêter la surveillance. */ }
    }
}
