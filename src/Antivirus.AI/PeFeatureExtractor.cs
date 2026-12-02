namespace Antivirus.AI;

public record PeFeatures(
    double FileSizeLog,
    double Entropy,
    double SectionCount,
    double ImportCount
);

/// <summary>
/// Extrait les 4 caractéristiques d'un exécutable PE utilisées par le modèle.
///
/// ⚠ IMPORTANT : cette extraction doit rester IDENTIQUE à <c>GetFeatures</c> de Antivirus.AI.Trainer
/// (Program.cs). Le modèle a été entraîné avec ces définitions exactes ; si elles diffèrent à
/// l'exécution, les prédictions sont fausses (« train/serve skew »).
///
/// Note : le Trainer lit l'entrée n°0 des « data directories » (offset 96 / 112 de l'en-tête optionnel).
/// Dans le format PE, c'est la table d'EXPORT et non la table d'import. La caractéristique nommée
/// « ImportCount » est donc en réalité calculée sur la table d'export. Ce n'est pas grave tant que
/// l'entraînement et l'exécution utilisent la même définition, mais si le Trainer est corrigé un jour
/// (offset +8), il faudra corriger ici aussi ET réentraîner le modèle.
/// </summary>
public static class PeFeatureExtractor
{
    private const int EntropySampleBytes = 2_000_000;
    private const int MaxDescriptors = 500;
    private const int DescriptorSize = 20;

    public static bool TryExtract(string path, out PeFeatures features)
    {
        features = null!;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length < 64) return false;

            using var fs = new FileStream(
                path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.RandomAccess);
            long length = fs.Length;
            if (length < 64) return false;

            // Signature « MZ »
            var mz = ReadAt(fs, 0, 2);
            if (mz[0] != (byte)'M' || mz[1] != (byte)'Z') return false;

            // Signature « PE »
            int pe = BitConverter.ToInt32(ReadAt(fs, 0x3C, 4), 0);
            if (pe <= 0 || pe + 24 >= length) return false;
            var peSig = ReadAt(fs, pe, 2);
            if (peSig[0] != (byte)'P' || peSig[1] != (byte)'E') return false;

            // Taille (échelle logarithmique) et entropie sur les 2 premiers Mo.
            float sizeLog = (float)Math.Log10(length + 1);
            double entropy = ComputeEntropy(fs, length);

            int sec = BitConverter.ToUInt16(ReadAt(fs, pe + 6, 2), 0);
            int imp = 0;

            try
            {
                ushort optSize = BitConverter.ToUInt16(ReadAt(fs, pe + 20, 2), 0);
                int opt = pe + 24;
                if (sec > 0 && sec < 100)
                {
                    ushort magic = BitConverter.ToUInt16(ReadAt(fs, opt, 2), 0);
                    bool is64 = magic == 0x20b;
                    int dirOff = opt + (is64 ? 112 : 96);
                    uint rva = BitConverter.ToUInt32(ReadAt(fs, dirOff, 4), 0);
                    if (rva != 0)
                    {
                        int table = opt + optSize;
                        long tableOff = -1;
                        for (int i = 0; i < sec; i++)
                        {
                            int s = table + i * 40;
                            if (s + 40 > length) break;
                            var sh = ReadAt(fs, s, 40);
                            uint vs = BitConverter.ToUInt32(sh, 8);
                            uint va = BitConverter.ToUInt32(sh, 12);
                            uint rs = BitConverter.ToUInt32(sh, 16);
                            uint rp = BitConverter.ToUInt32(sh, 20);
                            if (rva >= va && rva < va + Math.Max(vs, rs))
                            {
                                tableOff = rp + (rva - va);
                                break;
                            }
                        }

                        if (tableOff >= 0 && tableOff < length)
                        {
                            int avail = (int)Math.Min(length - tableOff, (long)MaxDescriptors * DescriptorSize);
                            var block = ReadAt(fs, tableOff, avail);
                            for (int k = 0; k < MaxDescriptors; k++)
                            {
                                int off = k * DescriptorSize;
                                if (off + DescriptorSize > block.Length) break;
                                bool zero = true;
                                for (int j = 0; j < DescriptorSize; j++)
                                {
                                    if (block[off + j] != 0) { zero = false; break; }
                                }
                                if (zero) break;
                                imp++;
                            }
                        }
                    }
                }
            }
            catch
            {
                // Comme dans le Trainer : en cas d'en-tête tronqué, on garde les valeurs déjà lues.
            }

            features = new PeFeatures(
                FileSizeLog: sizeLog,
                Entropy: (float)entropy,
                SectionCount: sec,
                ImportCount: imp
            );
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static double ComputeEntropy(FileStream fs, long length)
    {
        int sample = (int)Math.Min(length, EntropySampleBytes);
        if (sample <= 0) return 0;

        var buffer = ReadAt(fs, 0, sample);
        var freq = new long[256];
        for (int i = 0; i < sample; i++) freq[buffer[i]]++;

        double entropy = 0;
        foreach (var c in freq)
        {
            if (c == 0) continue;
            double p = (double)c / sample;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static byte[] ReadAt(FileStream fs, long offset, int count)
    {
        if (offset < 0 || count < 0 || offset + count > fs.Length)
            throw new EndOfStreamException();
        fs.Seek(offset, SeekOrigin.Begin);
        var buffer = new byte[count];
        fs.ReadExactly(buffer, 0, count);
        return buffer;
    }
}
