using System.Text.Json;

namespace CistaNAS.Web.Services.V8;

// A permanent, location-bound setup intent prevents ordinary legacy fallback
// even if a fresh setup stops before writing its first database/storage claim.
internal static class V8StandardLocalSetupIntent
{
    internal static string? IntentPath(string legacy)
    {
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(legacy));
        string? parent = Path.GetDirectoryName(root);
        return parent is null ? null : Path.Combine(parent, Path.GetFileName(root) + ".v8-setup-intent");
    }

    internal static bool Exists(string legacy)
    {
        if (IntentPath(legacy) is not { } path) return false;
        V8NormalReadAdmission.RejectLink(path);
        return File.Exists(path) || Directory.Exists(path);
    }

    private static byte[] Expected(V8StandardLocalStorageLayout layout)
    {
        static string Canonical(string value) => OperatingSystem.IsWindows() ? value.ToUpperInvariant() : value;
        return JsonSerializer.SerializeToUtf8Bytes(new[] { "CistaNAS/v8/standard-local-setup-intent/v1",
            Canonical(layout.LegacyRoot), Canonical(layout.V8Root), Canonical(layout.DatabasePath) });
    }

    internal static void CreateNew(V8StandardLocalStorageLayout layout)
    {
        string path = IntentPath(layout.LegacyRoot) ?? throw new InvalidDataException("Named fresh data root required.");
        foreach (string root in new[] { layout.LegacyRoot, layout.V8Root, layout.DatabasePath, path })
        {
            V8NormalReadAdmission.RejectLink(root);
            if (File.Exists(root) || Directory.Exists(root))
                throw new InvalidDataException("Fresh setup requires entirely new DB and storage paths, never an existing deployment.");
        }
        V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(path)!);
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(Expected(layout));
        stream.Flush(flushToDisk: true);
        // No automatic removal, even after failure. Only the exact closed signed
        // standard binding can enable ordinary writing at these locations.
    }

    internal static void RequireExact(V8StandardLocalStorageLayout layout)
    {
        string path = IntentPath(layout.LegacyRoot) ?? throw new InvalidDataException("Named setup root required.");
        V8NormalReadAdmission.RejectLink(path);
        byte[] expected = Expected(layout);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length != expected.Length) throw new InvalidDataException("The setup intent is incomplete or foreign.");
        byte[] bytes = new byte[expected.Length];
        input.ReadExactly(bytes);
        if (!bytes.AsSpan().SequenceEqual(expected) || input.ReadByte() != -1)
            throw new InvalidDataException("The setup intent is incomplete or foreign.");
    }
}
