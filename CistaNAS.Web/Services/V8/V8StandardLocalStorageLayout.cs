using CistaNAS.Web.Configuration;

namespace CistaNAS.Web.Services.V8;

/// <summary>Resolve the standard local V8 object location without creating,
/// opening or changing any DB or storage. Legacy local storage enumerates the
/// entire DataRoot, so a child prefix is not a safe coexistence boundary.
/// This is a preflight only, not evidence of a fresh or admitted deployment.</summary>
internal sealed record V8StandardLocalStorageLayout(string LegacyRoot, string V8Root, string DatabasePath)
{
    internal static V8StandardLocalStorageLayout Resolve(CistaNasOptions options)
    {
        if (!options.Storage.Provider.Equals("local", StringComparison.OrdinalIgnoreCase)
            || !options.Database.Provider.Equals("sqlite", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Standard local V8 requires local storage with SQLite.");
        string legacy = Full(options.DataRoot);
        string parent = Path.GetDirectoryName(legacy)
            ?? throw new InvalidDataException("A filesystem root cannot be the standard local data directory.");
        string name = Path.GetFileName(legacy);
        if (name.Length == 0) throw new InvalidDataException("A named legacy data directory is required.");
        string v8 = Full(Path.Combine(parent, name + ".v8"));
        string db = Full(options.Database.ConnectionString ?? Path.Combine(legacy, "cista.db"));
        RequireDisjoint(legacy, v8);
        // The SQLite DB must not lie inside the immutable V8 object root,
        // nor can a configured DB path also be an ancestor of that root.
        RequireDisjoint(db, v8);
        if (options.Backup.Enabled && options.Backup.DestinationPath is { Length: > 0 } destination)
            RequireDisjoint(Full(Path.IsPathFullyQualified(destination)
                ? destination : Path.Combine(legacy, destination)), v8);
        if (File.Exists(legacy) || File.Exists(v8) || Directory.Exists(db))
            throw new InvalidDataException("The standard V8 storage layout has conflicting file and directory roles.");
        return new(legacy, v8, db);
    }

    private static void RequireDisjoint(string a, string b)
    {
        if (V8NormalReadAdmission.Within(a, b) || V8NormalReadAdmission.Within(b, a))
            throw new InvalidDataException("Legacy, V8, database and backup locations must not overlap the V8 object root.");
    }

    private static string Full(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new InvalidDataException("A nonempty path is required.");
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        // Check the location and every ancestor, even when a leaf is not yet
        // created. A missing leaf is not proof that its other half is empty.
        for (string? current = full; current is not null; current = Path.GetDirectoryName(current))
            V8NormalReadAdmission.RejectLink(current);
        return full;
    }
}
