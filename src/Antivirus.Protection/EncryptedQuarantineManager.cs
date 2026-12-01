using System.Security.Cryptography;
using System.Text.Json;
using Antivirus.Core.Interfaces;
using Antivirus.Core.Models;

namespace Antivirus.Protection;

/// <summary>Quarantaine AES-GCM avec clé fournie par l'hôte, empreinte vérifiée avant toute restauration.</summary>
public sealed class EncryptedQuarantineManager : IQuarantineManager
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private readonly string _root;
    private readonly IQuarantineKeyProvider _keyProvider;
    private readonly SystemPathGuard _pathGuard;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly JsonSerializerOptions _jsonOptions = new() { WriteIndented = true };

    public EncryptedQuarantineManager(string quarantineDirectory, IQuarantineKeyProvider keyProvider, SystemPathGuard? pathGuard = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(quarantineDirectory);
        _root = Path.GetFullPath(quarantineDirectory);
        _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));
        _pathGuard = pathGuard ?? new SystemPathGuard();
    }

    public async Task<QuarantineItem> QuarantineAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var source = Path.GetFullPath(filePath);
        _pathGuard.EnsureAllowed(source, "mise en quarantaine");
        if (!File.Exists(source)) throw new FileNotFoundException("Fichier à isoler introuvable.", source);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(_root);
            var id = Guid.NewGuid();
            var bytes = await File.ReadAllBytesAsync(source, cancellationToken).ConfigureAwait(false);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            var ciphertext = new byte[bytes.Length];
            var tag = new byte[TagSize];
            var key = await GetValidatedKeyAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                using var aes = new AesGcm(key, TagSize);
                aes.Encrypt(nonce, bytes, ciphertext, tag);
                var encryptedPath = Path.Combine(_root, $"{id:N}.qtn");
                var payload = new byte[NonceSize + TagSize + ciphertext.Length];
                nonce.CopyTo(payload, 0);
                tag.CopyTo(payload, NonceSize);
                ciphertext.CopyTo(payload, NonceSize + TagSize);
                await File.WriteAllBytesAsync(encryptedPath, payload, cancellationToken).ConfigureAwait(false);

                var item = new QuarantineItem(id, source, encryptedPath, DateTimeOffset.UtcNow, bytes.LongLength,
                    hash, ThreatLevel.Eleve, "Isolation demandée par l'utilisateur ou le moteur de protection.");
                await WriteMetadataAsync(item, cancellationToken).ConfigureAwait(false);
                // Le fichier source n'est retiré qu'après écriture complète du contenu chiffré et des métadonnées.
                File.Delete(source);
                CryptographicOperations.ZeroMemory(bytes);
                return item;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(ciphertext);
            }
        }
        finally { _gate.Release(); }
    }

    public async Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(_root)) return Array.Empty<QuarantineItem>();
        var items = new List<QuarantineItem>();
        foreach (var path in Directory.EnumerateFiles(_root, "*.json", SearchOption.TopDirectoryOnly))
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using var stream = File.OpenRead(path);
            var item = await JsonSerializer.DeserializeAsync<QuarantineItem>(stream, _jsonOptions, cancellationToken).ConfigureAwait(false);
            if (item is not null && File.Exists(item.EncryptedFilePath)) items.Add(item);
        }
        return items.OrderByDescending(x => x.QuarantinedAt).ToArray();
    }

    public async Task RestoreAsync(Guid id, string? destinationPath = null, bool overwrite = false, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var item = await GetItemAsync(id, cancellationToken).ConfigureAwait(false);
            var destination = Path.GetFullPath(destinationPath ?? item.OriginalPath);
            _pathGuard.EnsureAllowed(destination, "restauration");
            if (File.Exists(destination) && !overwrite)
                throw new IOException("La destination existe déjà; choisissez un autre chemin ou demandez explicitement le remplacement.");

            var payload = await File.ReadAllBytesAsync(item.EncryptedFilePath, cancellationToken).ConfigureAwait(false);
            if (payload.Length < NonceSize + TagSize) throw new CryptographicException("Contenu de quarantaine tronqué.");
            var key = await GetValidatedKeyAsync(cancellationToken).ConfigureAwait(false);
            var plaintext = new byte[payload.Length - NonceSize - TagSize];
            try
            {
                using var aes = new AesGcm(key, TagSize);
                aes.Decrypt(payload.AsSpan(0, NonceSize), payload.AsSpan(NonceSize + TagSize),
                    payload.AsSpan(NonceSize, TagSize), plaintext);
                var actualHash = Convert.ToHexString(SHA256.HashData(plaintext));
                if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actualHash), Convert.FromHexString(item.Sha256)))
                    throw new CryptographicException("Empreinte SHA-256 incorrecte; restauration annulée.");

                var directory = Path.GetDirectoryName(destination) ?? throw new IOException("Dossier de destination invalide.");
                Directory.CreateDirectory(directory);
                await WriteRestoredFileAsync(destination, plaintext, overwrite, cancellationToken).ConfigureAwait(false);
                await VerifyRestoredFileAsync(destination, item.Sha256, cancellationToken).ConfigureAwait(false);
                File.Delete(item.EncryptedFilePath);
                File.Delete(GetMetadataPath(id));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally { _gate.Release(); }
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var item = await GetItemAsync(id, cancellationToken).ConfigureAwait(false);
            File.Delete(item.EncryptedFilePath);
            File.Delete(GetMetadataPath(id));
        }
        finally { _gate.Release(); }
    }

    private async Task<byte[]> GetValidatedKeyAsync(CancellationToken ct)
    {
        var key = await _keyProvider.GetKeyAsync(ct).ConfigureAwait(false);
        if (key.Length != KeySize)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new CryptographicException("Le fournisseur doit retourner une clé AES de 256 bits.");
        }
        return key;
    }

    private async Task<QuarantineItem> GetItemAsync(Guid id, CancellationToken ct)
    {
        var path = GetMetadataPath(id);
        if (!File.Exists(path)) throw new FileNotFoundException("Élément de quarantaine introuvable.", path);
        await using var stream = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<QuarantineItem>(stream, _jsonOptions, ct).ConfigureAwait(false)
            ?? throw new InvalidDataException("Métadonnées de quarantaine invalides.");
    }

    private Task WriteMetadataAsync(QuarantineItem item, CancellationToken ct) =>
        File.WriteAllTextAsync(GetMetadataPath(item.Id), JsonSerializer.Serialize(item, _jsonOptions), ct);

    private string GetMetadataPath(Guid id) => Path.Combine(_root, $"{id:N}.json");

    private static async Task WriteRestoredFileAsync(string path, byte[] data, bool overwrite, CancellationToken ct)
    {
        var options = overwrite ? FileMode.Create : FileMode.CreateNew;
        await using var stream = new FileStream(path, options, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        await stream.WriteAsync(data, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task VerifyRestoredFileAsync(string path, string expectedHash, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        var actual = Convert.ToHexString(await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false));
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actual), Convert.FromHexString(expectedHash)))
            throw new CryptographicException("Vérification du fichier restauré échouée.");
    }
}
