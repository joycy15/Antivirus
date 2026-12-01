namespace Antivirus.AI;

public record PeFeatures(
    double FileSizeLog,
    double Entropy,
    double SectionCount,
    double ImportCount
);

public static class PeFeatureExtractor
{
    public static bool TryExtract(string path, out PeFeatures features)
    {
        features = null!;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length < 64) return false;

            using var fs = File.OpenRead(path);
            using var br = new BinaryReader(fs);

            if (br.ReadUInt16() != 0x5A4D) return false; // MZ

            fs.Seek(0x3C, SeekOrigin.Begin);
            int peOffset = br.ReadInt32();
            fs.Seek(peOffset, SeekOrigin.Begin);

            if (br.ReadUInt32() != 0x00004550) return false; // PE

            br.ReadUInt16(); // Machine
            ushort numSections = br.ReadUInt16();
            br.ReadUInt32(); // TimeDateStamp
            br.ReadUInt32(); // PointerToSymbolTable
            br.ReadUInt32(); // NumberOfSymbols
            ushort sizeOpt = br.ReadUInt16();
            br.ReadUInt16(); // Characteristics

            double entropy = ComputeEntropy(path);

            // On saute l'optional header, puis on compte les sections .idata / .rdata
            long optStart = fs.Position;
            fs.Seek(optStart + sizeOpt, SeekOrigin.Begin);

            int importCount = 0;
            for (int i = 0; i < numSections; i++)
            {
                byte[] nameBytes = br.ReadBytes(8);
                string name = System.Text.Encoding.ASCII.GetString(nameBytes).TrimEnd('\0');
                if (name.Contains(".idata") || name.Contains(".rdata")) importCount++;
                br.ReadBytes(32);
            }

            features = new PeFeatures(
                FileSizeLog: Math.Log10(info.Length + 1),
                Entropy: entropy,
                SectionCount: numSections,
                ImportCount: importCount
            );
            return true;
        }
        catch { return false; }
    }

    private static double ComputeEntropy(string path)
    {
        long[] counts = new long[256];
        long total = 0;
        using var fs = File.OpenRead(path);
        byte[] buffer = new byte[8192];
        int read;
        long limit = 256 * 1024;
        while ((read = fs.Read(buffer, 0, buffer.Length)) > 0 && total < limit)
        {
            int toCount = (int)Math.Min(read, limit - total);
            for (int i = 0; i < toCount; i++) counts[buffer[i]]++;
            total += toCount;
        }
        if (total == 0) return 0;
        double entropy = 0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = (double)counts[i] / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}