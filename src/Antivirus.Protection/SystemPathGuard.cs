namespace Antivirus.Protection;

/// <summary>Bloque les opérations automatiques dans les répertoires Windows protégés.</summary>
public sealed class SystemPathGuard
{
    private readonly string[] _protectedRoots;

    public SystemPathGuard(IEnumerable<string>? additionalProtectedRoots = null)
    {
        var roots = new List<string>();
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windows)) roots.Add(windows);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles)) roots.Add(programFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(programFilesX86)) roots.Add(programFilesX86);
        if (additionalProtectedRoots is not null) roots.AddRange(additionalProtectedRoots);
        _protectedRoots = roots.Select(Normalize).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public bool IsProtected(string path)
    {
        var fullPath = Normalize(path);
        return _protectedRoots.Any(root => fullPath.Equals(root, StringComparison.OrdinalIgnoreCase)
            || fullPath.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            || fullPath.StartsWith(root + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
    }

    public void EnsureAllowed(string path, string operation)
    {
        if (IsProtected(path))
            throw new UnauthorizedAccessException($"Opération refusée : {operation} sur un chemin système protégé.");
    }

    private static string Normalize(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }
}
