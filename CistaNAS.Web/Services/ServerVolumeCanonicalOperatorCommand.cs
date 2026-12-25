using System.Text.Json;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Configuration;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace CistaNAS.Web.Identity;

/// <summary>Explicit offline candidate command. The normally configured DB and
/// object store are the independent candidate, never the retained source. Source
/// SQLite is opened read-only and source storage exposes only reads.</summary>
internal static class ServerVolumeCanonicalOperatorCommand
{
    internal const string CommandKey = "canonical-wrap-candidate-command";

    internal static void ValidateServingConfiguration(CistaNasOptions options)
    {
        string provider = options.Storage.Provider.ToLowerInvariant();
        string db = options.Database.Provider.ToLowerInvariant();
        if (provider is not ("local" or "s3") || db is not ("sqlite" or "postgresql")
            || provider == "s3" && db != "postgresql")
            throw new InvalidOperationException("Canonical ordinary serving requires local SQLite/PostgreSQL or S3-compatible storage with PostgreSQL.");
        if (provider == "s3")
        {
            if (options.Volume.ChunkStorage != "auto")
                throw new InvalidOperationException("Canonical S3 serving requires chunk storage for newly created volumes.");
            if (!string.IsNullOrWhiteSpace(options.Storage.EndpointOverride)
                && !options.Storage.CanonicalAdmissionCompatibleEndpointOptIn)
                throw new InvalidOperationException("Compatible S3 canonical admission requires explicit opt-in and a live conditional probe.");
        }
        string root = RequireDirectory(options.DataRoot);
        if (options.Storage.VolumeDataPath is { } dataPath && !SamePath(root, RequireDirectory(dataPath)))
            throw new InvalidOperationException("Canonical ordinary serving requires the verified local data root, not a separate volume data path.");
        if (options.Database.Provider.ToLowerInvariant() == "sqlite")
            _ = RequireFile(options.Database.ConnectionString ?? Path.Combine(root, "cista.db"));
        else if (string.IsNullOrWhiteSpace(options.Database.ConnectionString))
            throw new InvalidOperationException("An explicit bound PostgreSQL database is required.");
        if (options.Backup.Enabled)
            throw new InvalidOperationException("Automatic backup is not permitted for canonical serving; use independently verified stopped pairs.");
    }

    internal static void ValidateConfiguration(IConfiguration configuration, CistaNasOptions candidate)
    {
        string command = configuration[CommandKey] ?? "";
        if (command is not ("verify" or "import" or "verify-canonical" or "prepare-serving" or "rebind-serving-candidate" or "recover-crashed-candidate")
            || !bool.TryParse(configuration["canonical-wrap-confirm-stopped-retained"], out bool stopped) || !stopped)
            throw new InvalidOperationException("Use verify, import, verify-canonical, prepare-serving, rebind-serving-candidate or recover-crashed-candidate with explicit operator confirmation of stopped writers and retained prior pair.");
        if (configuration.GetSection("PrivateV8OwnerPair").Exists())
            throw new InvalidOperationException("The stopped canonical command is exclusive of the dedicated V8 profile.");
        string priorRoot = RequireDirectory(configuration["canonical-wrap-prior-storage-root"]);
        string candidateRoot = RequireDirectory(candidate.DataRoot);
        RequireDisjoint(priorRoot, candidateRoot);
        string provider = configuration["canonical-wrap-prior-provider"] ?? "";
        string priorConnection = configuration["canonical-wrap-prior-connection"]
            ?? throw new InvalidOperationException("An independent retained database connection is required.");
        if (candidate.Storage.Provider.ToLowerInvariant() is not ("local" or "s3"))
            throw new InvalidOperationException("Only independently prepared local or S3-compatible candidate storage is supported.");
        if (provider != candidate.Database.Provider.ToLowerInvariant())
            throw new InvalidOperationException("The candidate and prior DB providers must match.");
        if (provider == "sqlite")
        {
            string sourceFile = RequireFile(new SqliteConnectionStringBuilder(priorConnection).DataSource);
            string candidateFile = RequireFile(candidate.Database.ConnectionString
                ?? Path.Combine(candidateRoot, "cista.db"));
            if (SamePath(sourceFile, candidateFile) || IsWithin(sourceFile, candidateRoot)
                || IsWithin(candidateFile, priorRoot))
                throw new InvalidOperationException("The candidate DB overlaps the retained source.");
        }
        else if (provider == "postgresql")
        {
            var source = new NpgsqlConnectionStringBuilder(priorConnection);
            var target = new NpgsqlConnectionStringBuilder(candidate.Database.ConnectionString
                ?? throw new InvalidOperationException("An independent candidate connection is required."));
            if (string.IsNullOrWhiteSpace(source.Database) || string.IsNullOrWhiteSpace(target.Database)
                || string.Equals(source.Database, target.Database, StringComparison.Ordinal))
                throw new InvalidOperationException("Explicit distinct retained and candidate database names are required.");
        }
        else throw new InvalidOperationException("The retained DB provider must be sqlite or postgresql.");
    }

    internal static async Task RunAsync(IConfiguration configuration, AppDbContext candidateDb,
        IStorageProvider candidateStorage, IServiceScopeFactory candidateScopes, CancellationToken ct)
    {
        string command = configuration[CommandKey] ?? "";
        if (command is not ("verify" or "import" or "verify-canonical" or "prepare-serving" or "rebind-serving-candidate" or "recover-crashed-candidate")
            || !bool.TryParse(configuration["canonical-wrap-confirm-stopped-retained"], out bool stopped) || !stopped)
            throw new InvalidOperationException("Use verify, import, verify-canonical, prepare-serving, rebind-serving-candidate or recover-crashed-candidate with explicit operator confirmation of stopped writers and retained prior pair.");
        string priorRoot = RequireDirectory(configuration["canonical-wrap-prior-storage-root"]);
        string provider = configuration["canonical-wrap-prior-provider"] ?? "";
        string connection = configuration["canonical-wrap-prior-connection"]
            ?? throw new InvalidOperationException("An independent retained database connection is required.");
        var identity = JsonSerializer.Deserialize<string[]>(candidateStorage.RecoveryIdentity)
            ?? throw new InvalidOperationException("The candidate storage identity is unavailable.");
        string? candidateRoot = null;
        if (candidateStorage is LocalStorageProvider && identity.Length == 2 && identity[0] == "local")
        {
            candidateRoot = RequireDirectory(identity[1]);
            RequireDisjoint(priorRoot, candidateRoot);
        }
        else if (candidateStorage is not S3StorageProvider)
            throw new InvalidOperationException("Only the qualified local and S3-compatible candidate storage paths are supported.");

        var options = new DbContextOptionsBuilder<AppDbContext>();
        if (provider == "sqlite")
        {
            var prior = new SqliteConnectionStringBuilder(connection);
            string sourceDb = RequireFile(prior.DataSource);
            if (candidateRoot is not null && IsWithin(sourceDb, candidateRoot))
                throw new InvalidOperationException("The retained database overlaps the candidate storage root.");
            if (!candidateDb.Database.IsSqlite())
                throw new InvalidOperationException("The candidate and prior DB providers must match.");
            string candidateFile = RequireFile(candidateDb.Database.GetDbConnection().DataSource);
            if (IsWithin(candidateFile, priorRoot) || SamePath(candidateFile, sourceDb))
                throw new InvalidOperationException("The candidate DB overlaps the retained source.");
            // ReadOnly alone may still create SQLite WAL/shm files. Use a
            // stopped, fully checkpointed immutable backup with no sidecars.
            // Refuse rather than ignore any potentially uncheckpointed journal.
            if (File.Exists(sourceDb + "-wal") || File.Exists(sourceDb + "-shm")
                || File.Exists(sourceDb + "-journal"))
                throw new InvalidOperationException("The retained SQLite backup must be stopped and checkpointed with no journal sidecars.");
            prior.DataSource = new Uri(sourceDb).AbsoluteUri + "?immutable=1";
            prior.Mode = SqliteOpenMode.ReadOnly;
            prior.Pooling = false;
            options.UseSqlite(prior.ConnectionString, m => m.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
        }
        else if (provider == "postgresql")
        {
            if (candidateDb.Database.ProviderName != "Npgsql.EntityFrameworkCore.PostgreSQL")
                throw new InvalidOperationException("The candidate and prior DB providers must match.");
            var prior = new NpgsqlConnectionStringBuilder(connection) { Pooling = false };
            // A disposable restored database using restricted/read-only
            // credentials is expected; this connection itself also refuses writes.
            prior.Options = string.IsNullOrWhiteSpace(prior.Options)
                ? "-c default_transaction_read_only=on"
                : prior.Options + " -c default_transaction_read_only=on";
            options.UseNpgsql(prior.ConnectionString, m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
        }
        else throw new InvalidOperationException("The retained DB provider must be sqlite or postgresql.");

        await using var priorDb = new AppDbContext(options.Options);
        // No migration or initialization is ever applied to either DB by
        // this command. Require separately prepared current-schema copies.
        if ((await priorDb.Database.GetPendingMigrationsAsync(ct)).Any()
            || (await candidateDb.Database.GetPendingMigrationsAsync(ct)).Any())
            throw new InvalidOperationException("Both independent verification copies must already have the current database schema.");
        var source = new ReadOnlyStorage(new LocalStorageProvider(priorRoot));
        bool allowCompatible = configuration.GetValue<bool>("CistaNas:Storage:CanonicalAdmissionCompatibleEndpointOptIn");
        if (command is "verify" or "verify-canonical")
        {
            var report = await ServerVolumeCanonicalPairVerifier.VerifyAsync(priorDb, source,
                candidateDb, candidateStorage, true, ct);
            if (command == "verify-canonical")
            {
                int retainedReady = await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(priorDb, source, ct);
                int candidateReady = await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(candidateDb, candidateStorage, ct);
                if (retainedReady != report.Volumes || candidateReady != report.Volumes)
                    throw new InvalidDataException("The canonical serving inventory differs from the verified pair.");
                Console.WriteLine($"CANONICAL_WRAP_OPERATOR_CANONICAL_PAIR_READY VOLUMES={report.Volumes} OBJECTS={report.Objects} AUTHORITY={report.AuthoritySha256} OBJECT_SET={report.ObjectSetSha256}");
            }
            else Console.WriteLine($"CANONICAL_WRAP_OPERATOR_VERIFIED VOLUMES={report.Volumes} OBJECTS={report.Objects} BYTES={report.Bytes} AUTHORITY={report.AuthoritySha256} OBJECT_SET={report.ObjectSetSha256}");
        }
        else if (command == "recover-crashed-candidate")
        {
            if (!Guid.TryParseExact(configuration["canonical-wrap-recovery-deployment"], "N", out Guid deployment)
                || !Guid.TryParseExact(configuration["canonical-wrap-recovery-writer"], "N", out Guid writer)
                || !Guid.TryParseExact(configuration["canonical-wrap-recovery-revision"], "N", out Guid revision)
                || deployment == Guid.Empty || writer == Guid.Empty || revision == Guid.Empty)
                throw new InvalidOperationException("The exact stopped crashed deployment, writer and revision IDs are required.");
            var claim = new ServerVolumeCanonicalPairVerifier.CrashedClaim(deployment, writer, revision);
            var recovered = await ServerVolumeCanonicalRuntimeAdmission.RecoverCrashedCandidateAsync(priorDb, source,
                candidateDb, candidateStorage, claim, true, ct, allowCompatible);
            Console.WriteLine($"CANONICAL_WRAP_OPERATOR_RECOVERED_CRASHED_CANDIDATE DEPLOYMENT={recovered.Binding.DeploymentId:N} VOLUMES={recovered.Verified.Volumes} OBJECTS={recovered.Verified.Objects} SOURCE_RETAINED NO_LISTENER");
        }
        else if (command == "rebind-serving-candidate")
        {
            var rebound = await ServerVolumeCanonicalRuntimeAdmission.RebindStoppedCandidateAsync(priorDb, source,
                candidateDb, candidateStorage, true, ct, allowCompatible);
            Console.WriteLine($"CANONICAL_WRAP_OPERATOR_REBOUND_CANDIDATE DEPLOYMENT={rebound.Binding.DeploymentId:N} VOLUMES={rebound.Verified.Volumes} OBJECTS={rebound.Verified.Objects} SOURCE_RETAINED NO_LISTENER");
        }
        else if (command == "prepare-serving")
        {
            var binding = await ServerVolumeCanonicalRuntimeAdmission.PrepareAsync(priorDb, source,
                candidateDb, candidateStorage, true, ct, allowCompatible);
            Console.WriteLine($"CANONICAL_WRAP_OPERATOR_PREPARED_SERVING DEPLOYMENT={binding.DeploymentId:N} STORAGE={binding.StorageIdentitySha256} NO_LISTENER");
        }
        else
        {
            var report = await ServerVolumeCanonicalStoppedCutover.ImportCandidateAsync(priorDb, source,
                candidateDb, candidateStorage, candidateScopes, true, ct);
            Console.WriteLine($"CANONICAL_WRAP_OPERATOR_IMPORTED_CANDIDATE VOLUMES={report.Volumes} DATA_OBJECTS={report.DataObjects} ORIGINAL_AUTHORITY={report.OriginalAuthoritySha256} CANDIDATE_AUTHORITY={report.CandidateAuthoritySha256} UNCHANGED_DATA={report.UnchangedDataSha256} SOURCE_RETAINED");
        }
    }

    private static string RequireDirectory(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value))
            throw new InvalidOperationException("An absolute independent existing storage directory is required.");
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));
        if (!Directory.Exists(full)) throw new InvalidOperationException("The retained/candidate directory does not exist.");
        for (DirectoryInfo? dir = new(full); dir is not null; dir = dir.Parent)
            if (dir.LinkTarget is not null)
                throw new InvalidOperationException("Linked storage directories are not accepted by the stopped operator.");
        return full;
    }

    private static string RequireFile(string value)
    {
        if (!Path.IsPathFullyQualified(value) || !File.Exists(value) || new FileInfo(value).LinkTarget is not null)
            throw new InvalidOperationException("An absolute independent existing database file is required.");
        _ = RequireDirectory(Path.GetDirectoryName(value)!);
        return Path.GetFullPath(value);
    }

    private static bool SamePath(string a, string b) => string.Equals(a, b,
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    private static bool IsWithin(string path, string root)
    {
        string relative = Path.GetRelativePath(root, path);
        return relative == "." || (!Path.IsPathRooted(relative) && relative != ".."
            && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal));
    }
    private static void RequireDisjoint(string a, string b)
    {
        if (IsWithin(a, b) || IsWithin(b, a))
            throw new InvalidOperationException("Retained and candidate storage roots must be independent and non-overlapping.");
    }

    private sealed class ReadOnlyStorage(IStorageProvider inner) : IStorageProvider
    {
        public string RecoveryIdentity => inner.RecoveryIdentity;
        public Task<byte[]?> ReadAsync(string path, CancellationToken ct = default) => inner.ReadAsync(path, ct);
        public Task<bool> CopyToAsync(string path, Stream target, CancellationToken ct = default) => inner.CopyToAsync(path, target, ct);
        public Task<bool> ExistsAsync(string path, CancellationToken ct = default) => inner.ExistsAsync(path, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default) => inner.ListAsync(prefix, ct);
        public Task WriteAsync(string path, Stream content, CancellationToken ct = default) => throw new NotSupportedException();
        public Task WriteAtomicAsync(string path, Stream content, CancellationToken ct = default) => throw new NotSupportedException();
        public Task DeleteAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IDisposable> AcquireLockAsync(string path, CancellationToken ct = default) => throw new NotSupportedException();
        public void RemoveLock(string path) => throw new NotSupportedException();
    }
}
