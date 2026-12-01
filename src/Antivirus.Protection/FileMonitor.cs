using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Channels;
using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;

namespace Antivirus.Protection;

/// <summary>Surveillance par FileSystemWatcher avec anti-rebond et file unique d'analyse.</summary>
public sealed class FileMonitor : IFileMonitor
{
    private const string EventCreated = "FichierCree";
    private const string EventModified = "FichierModifie";
    private const string EventQuarantined = "FichierMisEnQuarantaine";
    private readonly IScanner _scanner;
    private readonly IQuarantineManager _quarantine;
    private readonly ISecurityEventSink _eventSink;
    private readonly SystemPathGuard _pathGuard;
    private readonly TimeSpan _debounce;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _queuedOrRunning = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _lastScannedHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _pendingTypes = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _queuedTypes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Channel<string> _queue = Channel.CreateUnbounded<string>(new UnboundedChannelOptions { SingleReader = true });
    private CancellationTokenSource? _lifetime;
    private Task? _worker;

    public FileMonitor(IScanner scanner, IQuarantineManager quarantine, ISecurityEventSink eventSink,
        SystemPathGuard? pathGuard = null, TimeSpan? debounce = null)
    {
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _quarantine = quarantine ?? throw new ArgumentNullException(nameof(quarantine));
        _eventSink = eventSink ?? throw new ArgumentNullException(nameof(eventSink));
        _pathGuard = pathGuard ?? new SystemPathGuard();
        _debounce = debounce ?? TimeSpan.FromMilliseconds(500);
        if (_debounce < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(debounce));
    }

    public event EventHandler<ThreatAlert>? AlertRaised;

    public Task StartAsync(IEnumerable<string> folders, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folders);
        if (_lifetime is not null) throw new InvalidOperationException("Le moniteur est déjà démarré.");
        _lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _worker = Task.Run(() => ProcessQueueAsync(_lifetime.Token), CancellationToken.None);
        foreach (var folder in folders.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"Dossier surveillé introuvable : {folder}");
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
            _watchers.Add(watcher);
            watcher.EnableRaisingEvents = true;
        }
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_lifetime is null) return;
        foreach (var watcher in _watchers) watcher.EnableRaisingEvents = false;
        _lifetime.Cancel();
        _queue.Writer.TryComplete();
        foreach (var cts in _pending.Values) cts.Cancel();
        if (_worker is not null)
        {
            try { await _worker.WaitAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        }
        foreach (var watcher in _watchers) watcher.Dispose();
        _watchers.Clear();
        foreach (var cts in _pending.Values) cts.Dispose();
        _pending.Clear();
        _queuedOrRunning.Clear();
        _lastScannedHashes.Clear();
        _pendingTypes.Clear();
        _queuedTypes.Clear();
        _lifetime.Dispose();
        _lifetime = null;
        _worker = null;
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private void OnCreated(object sender, FileSystemEventArgs e) => Schedule(e.FullPath, EventCreated);
    private void OnChanged(object sender, FileSystemEventArgs e) => Schedule(e.FullPath, EventModified);
    private void OnRenamed(object sender, RenamedEventArgs e) => Schedule(e.FullPath, EventCreated);

    private void OnError(object sender, ErrorEventArgs e)
    {
        var path = ((FileSystemWatcher)sender).Path;
        PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "SurveillanceDegradee",
            ThreatLevel.Eleve, path, $"FileSystemWatcher a perdu des événements : {e.GetException().Message}"));
    }

    private void Schedule(string path, string eventType)
    {
        if (_lifetime is null || Directory.Exists(path)) return;
        var fullPath = Path.GetFullPath(path);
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
                var coalescedType = _pendingTypes.TryRemove(path, out var pendingType) ? pendingType : type;
                _queuedTypes[path] = coalescedType;
            }
            else _queuedOrRunning.TryRemove(path, out _);
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (_pending.TryGetValue(path, out var current) && ReferenceEquals(current, cts)) _pending.TryRemove(path, out _);
            cts.Dispose();
        }
    }

    private async Task ProcessQueueAsync(CancellationToken cancellationToken)
    {
        await foreach (var path in _queue.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            try
            {
                if (!File.Exists(path)) continue;
                var fileEventType = _queuedTypes.TryRemove(path, out var queuedType) ? queuedType : EventModified;
                var result = await _scanner.ScanAsync(path, cancellationToken).ConfigureAwait(false);
                if (result.Sha256 is not null && _lastScannedHashes.TryGetValue(path, out var previousHash)
                    && string.Equals(previousHash, result.Sha256, StringComparison.OrdinalIgnoreCase)) continue;
                if (result.Sha256 is not null) _lastScannedHashes[path] = result.Sha256;
                var isThreat = IsThreat(result);
                PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", fileEventType, result.Level, path,
                    isThreat ? string.Join("; ", result.Evidences.Select(x => x.Explanation)) : "Analyse terminée : aucune menace détectée."));
                if (!isThreat) continue;
                var alert = new ThreatAlert(Guid.NewGuid(), DateTimeOffset.UtcNow, result,
                    "Menace détectée dans un fichier surveillé.");
                if (AlertRaised is { } handlers)
                {
                    foreach (EventHandler<ThreatAlert> handler in handlers.GetInvocationList())
                    {
                        try { handler(this, alert); }
                        catch { /* Un abonné UI défaillant ne doit pas interrompre l'analyse. */ }
                    }
                }
                _pathGuard.EnsureAllowed(path, "quarantaine automatique");
                var item = await _quarantine.QuarantineAsync(path, cancellationToken).ConfigureAwait(false);
                PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", EventQuarantined,
                    result.Level, path, $"Fichier isolé et chiffré. Référence : {item.Id:N}. SHA-256: {item.Sha256}"));
            }
            catch (UnauthorizedAccessException ex)
            {
                PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "ActionRefusee",
                    ThreatLevel.Eleve, path, $"Action refusée : {ex.Message}"));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is IOException or CryptographicException or InvalidOperationException)
            {
                PublishSafely(new SecurityEvent(DateTime.UtcNow, "Protection", "AnalyseDegradee",
                    ThreatLevel.Moyen, path, $"Analyse incomplète; le fichier est conservé : {ex.Message}"));
            }
            finally { _queuedOrRunning.TryRemove(path, out _); }
        }
    }

    private static bool IsThreat(ScanResult result) => result.Level >= ThreatLevel.Eleve && result.Score >= 0.5;

    private void PublishSafely(SecurityEvent securityEvent)
    {
        try { _eventSink.Publish(securityEvent); }
        catch { /* Une panne du collecteur ne doit pas arrêter la surveillance. */ }
    }
}
