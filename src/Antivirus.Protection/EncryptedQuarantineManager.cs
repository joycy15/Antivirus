using System.Security.Cryptography;
using System.Text.Json;
using Antivirus.Core;

namespace Antivirus.Protection;

/// <summary>
/// Quarantaine AES-GCM avec clé fournie par l'hôte, empreinte vérifiée avant toute restauration.
/// Implémente le contrat commun <see cref="IQuarantineManager"/> ; les options avancées
/// (restaurer vers un autre chemin, écraser) restent disponibles sur cette classe.
/// </summary>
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

    public event EventHandler? Changed;

    public async Task<QuarantineItem> QuarantineAsync(string filePath, ThreatLevel level, CancellationToken cancellationToken = default)
    {
        string source = Path.GetFullPath(filePath);
        _pathGuard.EnsureAllowed(source, "mise en quarantaine");
        if (!File.Exists(source)) throw new FileNotFoundException("Fichier à isoler introuvable.", source);

        QuarantineRecord record;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            record = await EncryptAndStoreAsync(source, level, cancellationToken).ConfigureAwait(false);
        }
        finally { _gate.Release(); }

        Changed?.Invoke(this, EventArgs.Empty);
        return ToItem(record);
    }

    public async Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(_root)) return Array.Empty<QuarantineItem>();

        var items = new List<QuarantineItem>();
        foreach (string path in Directory.EnumerateFiles(_root, "*.json", SearchOption.TopDirectoryOnly))
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using FileStream stream = File.OpenRead(path);
            QuarantineRecord? record = await JsonSerializer
                .DeserializeAsync<QuarantineRecord>(stream, _jsonOptions, cancellationToken).ConfigureAwait(false);
            if (record is not null && File.Exists(record.EncryptedFilePath)) items.Add(ToItem(record));
        }

        return items.OrderByDescending(x => x.QuarantinedAt).ToArray();
    }

    /// <summary>Contrat commun : restaure le fichier à son emplacement d'origine, sans écraser.</summary>
    public Task RestoreAsync(Guid id, CancellationToken cancellationToken) =>
        RestoreAsync(id, null, false, cancellationToken);

    /// <summary>Restauration avancée : destination au choix et écrasement explicite.</summary>
    public async Task RestoreAsync(Guid id, string? destinationPath = null, bool overwrite = false, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            QuarantineRecord record = await GetRecordAsync(id, cancellationToken).ConfigureAwait(false);
            string destination = Path.GetFullPath(destinationPath ?? record.OriginalPath);
            _pathGuard.EnsureAllowed(destination, "restauration");
            if (File.Exists(destination) && !overwrite)
                throw new IOException("La destination existe déjà; choisissez un autre chemin ou demandez explicitement le remplacement.");

            byte[] payload = await File.ReadAllBytesAsync(record.EncryptedFilePath, cancellationToken).ConfigureAwait(false);
            if (payload.Length < NonceSize + TagSize) throw new CryptographicException("Contenu de quarantaine tronqué.");
            byte[] key = await GetValidatedKeyAsync(cancellationToken).ConfigureAwait(false);
            byte[] plaintext = new byte[payload.Length - NonceSize - TagSize];
            try
            {
                using var aes = new AesGcm(key, TagSize);
                aes.Decrypt(payload.AsSpan(0, NonceSize), payload.AsSpan(NonceSize + TagSize),
                    payload.AsSpan(NonceSize, TagSize), plaintext);
                string actualHash = Convert.ToHexString(SHA256.HashData(plaintext));
                if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actualHash), Convert.FromHexString(record.Sha256)))
                    throw new CryptographicException("Empreinte SHA-256 incorrecte; restauration annulée.");

                string directory = Path.GetDirectoryName(destination) ?? throw new IOException("Dossier de destination invalide.");
                Directory.CreateDirectory(directory);
                await WriteRestoredFileAsync(destination, plaintext, overwrite, cancellationToken).ConfigureAwait(false);
                await VerifyRestoredFileAsync(destination, record.Sha256, cancellationToken).ConfigureAwait(false);
                File.Delete(record.EncryptedFilePath);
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

        Changed?.Invoke(this, EventArgs.Empty);
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            QuarantineRecord record = await GetRecordAsync(id, cancellationToken).ConfigureAwait(false);
            File.Delete(record.EncryptedFilePath);
            File.Delete(GetMetadataPath(id));
        }
        finally { _gate.Release(); }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    private async Task<QuarantineRecord> EncryptAndStoreAsync(string source, ThreatLevel level, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_root);
        Guid id = Guid.NewGuid();
        byte[] bytes = await File.ReadAllBytesAsync(source, cancellationToken).ConfigureAwait(false);
        string hash = Convert.ToHexString(SHA256.HashData(bytes));
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[bytes.Length];
        byte[] tag = new byte[TagSize];
        byte[] key = await GetValidatedKeyAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, bytes, ciphertext, tag);
            string encryptedPath = Path.Combine(_root, $"{id:N}.qtn");
            byte[] payload = new byte[NonceSize + TagSize + ciphertext.Length];
            nonce.CopyTo(payload, 0);
            tag.CopyTo(payload, NonceSize);
            ciphertext.CopyTo(payload, NonceSize + TagSize);
            await File.WriteAllBytesAsync(encryptedPath, payload, cancellationToken).ConfigureAwait(false);

            var record = new QuarantineRecord(id, source, encryptedPath, DateTimeOffset.UtcNow, bytes.LongLength,
                hash, level, "Isolation demandée par l'utilisateur ou le moteur de protection.");
            await WriteMetadataAsync(record, cancellationToken).ConfigureAwait(false);
            // Le fichier source n'est retiré qu'après écriture complète du contenu chiffré et des métadonnées.
            File.Delete(source);
            CryptographicOperations.ZeroMemory(bytes);
            return record;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private async Task<byte[]> GetValidatedKeyAsync(CancellationToken cancellationToken)
    {
        byte[] key = await _keyProvider.GetKeyAsync(cancellationToken).ConfigureAwait(false);
        if (key.Length != KeySize)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new CryptographicException("Le fournisseur doit retourner une clé AES de 256 bits.");
        }

        return key;
    }

    private async Task<QuarantineRecord> GetRecordAsync(Guid id, CancellationToken cancellationToken)
    {
        string path = GetMetadataPath(id);
        if (!File.Exists(path)) throw new FileNotFoundException("Élément de quarantaine introuvable.", path);
        await using FileStream stream = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<QuarantineRecord>(stream, _jsonOptions, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidDataException("Métadonnées de quarantaine invalides.");
    }

    private Task WriteMetadataAsync(QuarantineRecord record, CancellationToken cancellationToken) =>
        File.WriteAllTextAsync(GetMetadataPath(record.Id), JsonSerializer.Serialize(record, _jsonOptions), cancellationToken);

    private string GetMetadataPath(Guid id) => Path.Combine(_root, $"{id:N}.json");

    /// <summary>Convertit l'enregistrement interne vers le modèle commun affiché par l'interface.</summary>
    private static QuarantineItem ToItem(QuarantineRecord record) =>
        new(record.Id, record.OriginalPath, record.Sha256, record.QuarantinedAt.LocalDateTime, record.Severity);

    private static async Task WriteRestoredFileAsync(string path, byte[] data, bool overwrite, CancellationToken cancellationToken)
    {
        FileMode mode = overwrite ? FileMode.Create : FileMode.CreateNew;
        await using var stream = new FileStream(path, mode, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task VerifyRestoredFileAsync(string path, string expectedHash, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        string actual = Convert.ToHexString(await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actual), Convert.FromHexString(expectedHash)))
            throw new CryptographicException("Vérification du fichier restauré échouée.");
    }

    /// <summary>Métadonnées complètes stockées à côté du fichier chiffré (plus riches que le modèle commun).</summary>
    private sealed record QuarantineRecord(
        Guid Id,
        string OriginalPath,
        string EncryptedFilePath,
        DateTimeOffset QuarantinedAt,
        long OriginalSize,
        string Sha256,
        ThreatLevel Severity,
        string? DetectionReason);
}
