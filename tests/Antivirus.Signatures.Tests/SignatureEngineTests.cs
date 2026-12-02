using System.Security.Cryptography;
using Antivirus.Core;
using Antivirus.Signatures.Database;
using Antivirus.Signatures.Engine;
using Antivirus.Signatures.Hashing;
using Microsoft.Data.Sqlite;

namespace Antivirus.Signatures.Tests;

public sealed class SignatureEngineTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "av-sig-" + Guid.NewGuid().ToString("N"));
    private readonly FakeSink _sink = new();
    private SignatureStore _store = null!;
    private SignatureEngine _engine = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        _store = new SignatureStore(Path.Combine(_dir, "signatures.db"));
        await _store.InitializeAsync();
        _engine = new SignatureEngine(_store, new Sha256FileHasher(), _sink);
    }

    public Task DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
        return Task.CompletedTask;
    }

    private string CreateFile(byte[] content)
    {
        string path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".bin");
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public async Task Initialize_AddsEicarSignature()
    {
        var entry = await _store.FindAsync(SignatureStore.EicarSha256);

        Assert.NotNull(entry);
        Assert.Equal(ThreatLevel.Critique, entry!.Level);
    }

    [Fact]
    public async Task Initialize_CalledTwice_DoesNotDuplicateEicar()
    {
        await _store.InitializeAsync();

        Assert.Equal(1, await _store.CountAsync());
    }

    [Fact]
    public async Task Scan_UnknownFile_IsLowThreat()
    {
        string path = CreateFile("fichier inoffensif"u8.ToArray());

        var result = await _engine.ScanFileAsync(path);

        Assert.Equal(ThreatLevel.Faible, result.Level);
        Assert.Empty(result.Evidence);
        Assert.False(result.IsDegraded);
        Assert.Empty(_sink.Events);
    }

    [Fact]
    public async Task Scan_KnownHash_IsCriticalWithEvidenceAndEvent()
    {
        byte[] content = "contenu considéré comme malveillant pour le test"u8.ToArray();
        string path = CreateFile(content);
        string hash = Convert.ToHexStringLower(SHA256.HashData(content));
        await _store.ImportAsync(new[] { $"{hash};Test.Malware;Critique" });

        var result = await _engine.ScanFileAsync(path);

        Assert.Equal(ThreatLevel.Critique, result.Level);
        Assert.Equal(1.0, result.Score);
        Assert.Equal(hash, result.File.Sha256);
        Assert.Single(result.Evidence);
        Assert.Contains("Test.Malware", result.Evidence[0].Explanation);
        var published = Assert.Single(_sink.Events);
        Assert.Equal("SignatureMatch", published.Type);
    }

    [Fact]
    public async Task Scan_MissingFile_ReturnsDegradedResultWithoutThrowing()
    {
        var result = await _engine.ScanFileAsync(Path.Combine(_dir, "absent.bin"));

        Assert.True(result.IsDegraded);
        Assert.False(string.IsNullOrEmpty(result.Evidence[0].Explanation));
        Assert.Equal(ThreatLevel.Faible, result.Level);
    }

    [Fact]
    public async Task Scan_CancelledToken_ThrowsOperationCanceled()
    {
        string path = CreateFile("x"u8.ToArray());
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _engine.ScanFileAsync(path, cts.Token));
    }

    [Fact]
    public async Task ScanFolder_ReturnsOneResultPerFile_IncludingSubfolders()
    {
        string folder = Path.Combine(_dir, "dossier-a-scanner");
        string subFolder = Path.Combine(folder, "sous-dossier");
        Directory.CreateDirectory(subFolder);
        File.WriteAllBytes(Path.Combine(folder, "a.bin"), "a"u8.ToArray());
        File.WriteAllBytes(Path.Combine(subFolder, "b.bin"), "b"u8.ToArray());

        var results = new List<ScanResult>();
        await foreach (ScanResult result in _engine.ScanFolderAsync(folder))
        {
            results.Add(result);
        }

        Assert.Equal(2, results.Count);
        Assert.All(results, r => Assert.Equal(ThreatLevel.Faible, r.Level));
    }

    [Fact]
    public async Task ScanFolder_MissingFolder_Throws()
    {
        await Assert.ThrowsAsync<DirectoryNotFoundException>(async () =>
        {
            await foreach (ScanResult _ in _engine.ScanFolderAsync(Path.Combine(_dir, "inexistant")))
            {
            }
        });
    }

    [Fact]
    public async Task Scan_FillsFileMetadata()
    {
        byte[] content = "contenu de test"u8.ToArray();
        string path = CreateFile(content);

        var result = await _engine.ScanFileAsync(path);

        Assert.Equal(path, result.File.Path);
        Assert.Equal(content.Length, result.File.Size);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(content)), result.File.Sha256);
    }

    [Fact]
    public async Task Import_IgnoresCommentsInvalidLinesAndDuplicates()
    {
        string h1 = new string('a', 64);
        string h2 = new string('B', 64);   // majuscules : doivent être normalisées
        var lines = new[]
        {
            "# commentaire",
            "",
            "pas-un-hash;Nom",
            $"{h1};Menace.A;Eleve",
            $"{h1};Menace.A;Eleve",          // doublon
            $"{h2};Menace.B",                // niveau par défaut
            SignatureStore.EicarSha256       // déjà en base
        };

        int added = await _store.ImportAsync(lines);

        Assert.Equal(2, added);
        Assert.Equal(3, await _store.CountAsync());
        var b = await _store.FindAsync(h2);
        Assert.Equal(ThreatLevel.Critique, b!.Level);
        var a = await _store.FindAsync(h1);
        Assert.Equal(ThreatLevel.Eleve, a!.Level);
    }

    private sealed class FakeSink : ISecurityEventSink
    {
        public List<SecurityEvent> Events { get; } = new();
        public void Emit(SecurityEvent securityEvent) => Events.Add(securityEvent);
    }
}
