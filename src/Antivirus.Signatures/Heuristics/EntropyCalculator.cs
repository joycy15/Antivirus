namespace Antivirus.Signatures.Heuristics;

/// <summary>Entropie de Shannon d'un bloc d'octets : de 0 (uniforme) à 8 (aléatoire parfait).</summary>
public static class EntropyCalculator
{
    public static double Compute(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        double entropy = 0.0;
        double length = data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0)
            {
                continue;
            }

            double p = counts[i] / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
