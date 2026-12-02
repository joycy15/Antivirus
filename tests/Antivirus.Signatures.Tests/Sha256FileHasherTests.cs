using System.Security.Cryptography;
using Antivirus.Signatures.Hashing;
using Xunit;

namespace Antivirus.Signatures.Tests;

public sealed class Sha256FileHasherTests : IDisposable
{
    // Valeurs de référence connues (publiées dans la norme SHA-256).
    private const string HashOfEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private const string HashOfAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private readonly Sha256FileHasher _hasher = new();
    private readonly List<string> _tempFiles = new();

    [Fact]
    public async Task FichierVide_DonneLeHashDuFichierVide()
    {
        string path = CreateTempFile(Array.Empty<byte>());

        string hash = await _hasher.ComputeHashAsync(path);

        Assert.Equal(HashOfEmpty, hash);
    }

    [Fact]
    public async Task ContenuAbc_DonneLeHashDeReference()
    {
        string path = CreateTempFile("abc"u8.ToArray());

        string hash = await _hasher.ComputeHashAsync(path);

        Assert.Equal(HashOfAbc, hash);
    }

    [Fact]
    public async Task GrosFichier_DonneLeMemeHashQueLeCalculEnMemoire()
    {
        // 5 Mo : plus grand que le tampon de lecture, donc plusieurs morceaux sont lus.
        byte[] content = new byte[5 * 1024 * 1024];
        new Random(42).NextBytes(content);
        string path = CreateTempFile(content);

        string hash = await _hasher.ComputeHashAsync(path);

        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(content)), hash);
    }

    [Fact]
    public async Task LeHashEstEnHexadecimalMinuscule_De64Caracteres()
    {
        string path = CreateTempFile("abc"u8.ToArray());

        string hash = await _hasher.ComputeHashAsync(path);

        Assert.Equal(64, hash.Length);
        Assert.Equal(hash.ToLowerInvariant(), hash);
    }

    [Fact]
    public async Task FichierDejaOuvertParUnAutreProgramme_PeutEtreLu()
    {
        string path = CreateTempFile(Array.Empty<byte>());

        // Un autre "programme" garde le fichier ouvert en écriture pendant l'analyse.
        using var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
        writer.Write("abc"u8);
        writer.Flush();

        string hash = await _hasher.ComputeHashAsync(path);

        Assert.Equal(HashOfAbc, hash);
    }

    [Fact]
    public async Task FichierInexistant_LeveFileNotFoundException()
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".bin");

        await Assert.ThrowsAsync<FileNotFoundException>(() => _hasher.ComputeHashAsync(path));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task CheminVideOuNul_LeveArgumentException(string? path)
    {
        await Assert.ThrowsAnyAsync<ArgumentException>(() => _hasher.ComputeHashAsync(path!));
    }

    [Fact]
    public async Task AnnulationDemandee_LeveOperationCanceledException()
    {
        string path = CreateTempFile("abc"u8.ToArray());
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _hasher.ComputeHashAsync(path, cts.Token));
    }

    private string CreateTempFile(byte[] content)
    {
        string path = Path.Combine(Path.GetTempPath(), "avtest_" + Guid.NewGuid().ToString("N") + ".bin");
        File.WriteAllBytes(path, content);
        _tempFiles.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (string path in _tempFiles)
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
                // Nettoyage des fichiers temporaires : une erreur ici ne doit pas faire échouer le test.
            }
        }
    }
}
