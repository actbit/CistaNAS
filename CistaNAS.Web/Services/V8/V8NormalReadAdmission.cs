using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// The operator must independently supply the complete stopped signed cut and
// stop every writer. A read profile admits only an already-existing detached
// source pair and a separate matching working pair. The source never serves
// authentication or file requests. No automatic restore or writer activation.
internal sealed class V8NormalReadAdmission(FileStream lease, Guid deploymentId, LocalStorageProvider storage,
    V8QuiescedLocalPair.VolumeReport[] reports) : IAsyncDisposable
{
    internal const string Marker = ".cistanas-v8-normal-readonly";
    internal const string OwnerMode = "verified-normal-read-only-v1";
    private const string LeaseName = ".cistanas-v8-normal-read.lock";
    internal Guid DeploymentId { get; } = deploymentId;
    internal LocalStorageProvider Storage { get; } = storage;
    internal IReadOnlyList<V8QuiescedLocalPair.VolumeReport> Reports { get; } = Array.AsReadOnly(reports);

    internal static async Task<V8NormalReadAdmission?> TryPrepareAsync(IConfiguration configuration, CistaNasOptions options,
        CancellationToken ct = default)
    {
        var mode = options.V8.NormalReadServing;
        if (!mode.Enabled)
        {
            RefuseReadRoot(options.DataRoot);
            if (options.Database.Provider == "sqlite" && options.Database.ConnectionString is { Length: > 0 } path)
                RefuseReadRoot(Path.GetDirectoryName(Path.GetFullPath(path))!);
            return null;
        }

        if (options.Storage.Provider != "local" || !options.Storage.EnableImmutableCreate
            || options.Database.Provider != "sqlite" || options.Backup.Enabled
            || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || options.V8.PasswordVaultEnabled || options.V8.DeploymentId == Guid.Empty
            || configuration.GetSection("PrivateV8OwnerPair").Exists()
            || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || configuration.GetValue<bool>("v7-restore-keys")
            || string.Equals(options.Network.SchemeMode, "http", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Normal V8 reading requires an explicit isolated SQLite/immutable local HTTPS pair.");
        var cuts = FreezeCuts(mode, options.V8.DeploymentId);
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
            TimeSpan.FromSeconds(mode.VerificationTimeoutSeconds));
        string source = RequireDirectory(mode.SourcePairDirectory);
        string work = RequireDirectory(options.DataRoot);
        // A detached verified database copy can retain historical admission
        // metadata. Neither the retained source nor working read copy may be
        // the actual marked writer root or carry its storage admission marker.
        V8LocalWriterAdmission.RefuseWriterRootMarker(source);
        V8LocalWriterAdmission.RefuseWriterRootMarker(work);
        if (Within(source, work) || Within(work, source)
            || File.Exists(Path.Combine(source, Marker)) || File.Exists(Path.Combine(source, V8QuiescedLocalPair.DedicatedWorkMarker))
            || File.Exists(Path.Combine(work, V8QuiescedLocalPair.DedicatedWorkMarker)))
            throw new InvalidOperationException("The independently stopped source and working pair must be distinct.");
        string database = Path.Combine(work, V8QuiescedLocalPair.DatabaseFile);
        if (string.IsNullOrWhiteSpace(options.Database.ConnectionString) || !Path.IsPathFullyQualified(options.Database.ConnectionString)
            || !Path.GetFullPath(options.Database.ConnectionString).Equals(database, PathComparison))
            throw new InvalidOperationException("The normal V8 login database must be the working pair's exact SQLite file.");
        string leasePath = Path.Combine(work, LeaseName);
        string markerPath = Path.Combine(work, Marker);
        RejectLink(leasePath);
        RejectLink(markerPath);
        var lease = new FileStream(leasePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            var sourceReports = await VerifyPairAsync(source, cuts, budget, ct);
            var workReports = await VerifyPairAsync(work, cuts, budget, ct);
            if (!sourceReports.SequenceEqual(workReports))
                throw new InvalidDataException("The existing working V8 pair differs from the independently verified source cut.");
            if (File.Exists(markerPath))
            {
                if (await File.ReadAllTextAsync(markerPath, ct) != OwnerMode)
                    throw new InvalidDataException("Unrecognized normal V8 working role marker.");
            }
            else
            {
                await using var marker = new FileStream(markerPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                await marker.WriteAsync(System.Text.Encoding.UTF8.GetBytes(OwnerMode), ct);
                marker.Flush(flushToDisk: true);
            }
            return new(lease, options.V8.DeploymentId, new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory),
                enableImmutableCreate: true), workReports);
        }
        catch { await lease.DisposeAsync(); throw; }
    }

    private static V8QuiescedLocalPair.VolumeCut[] FreezeCuts(V8NormalReadServingOptions mode, Guid deployment)
    {
        if (mode.Volumes.Count is < 1 or > V8QuiescedLocalPair.MaxPairedVolumes
            || mode.Volumes.Any(v => v.VolumeId == Guid.Empty || v.Epoch != 1
                || v.CatalogRevision is < 0 or > V8PairedSnapshotVerifier.MaxReceipts
                || v.OwnerId.Length is < 1 or > 256 || v.OwnerFingerprint.Length != 64 || v.OwnerFingerprint.Any(c => !Uri.IsHexDigit(c)))
            || mode.Volumes.Select(v => v.VolumeId).Distinct().Count() != mode.Volumes.Count)
            throw new InvalidDataException("The complete volume cut and independently pinned owners are required.");
        return mode.Volumes.OrderBy(v => v.VolumeId).Select(v => new V8QuiescedLocalPair.VolumeCut(
            new(deployment, v.VolumeId, v.Epoch, v.CatalogRevision), new(v.OwnerId, v.OwnerFingerprint.ToUpperInvariant()))).ToArray();
    }

    internal static async Task<V8QuiescedLocalPair.VolumeReport[]> VerifyPairAsync(string root,
        V8QuiescedLocalPair.VolumeCut[] cuts, V8PairVerificationBudget budget, CancellationToken ct)
    {
        string database = Path.Combine(root, V8QuiescedLocalPair.DatabaseFile);
        RejectLink(database);
        if (!File.Exists(database)) throw new InvalidDataException("The exact existing detached SQLite database is missing.");
        string objects = RequireDirectory(Path.Combine(root, V8QuiescedLocalPair.ObjectsDirectory));
        var storage = new LocalStorageProvider(objects, enableImmutableCreate: true);
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(new SqliteConnectionStringBuilder
            { DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString(),
            x => x.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
        await using var db = new AppDbContext(options);
        if (!(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("A current-schema, independently restored V8 pair is required.");
        var scopes = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (scopes.Length != cuts.Length || cuts.Any(c => !scopes.Any(v =>
            v.DeploymentId == c.Expected.DeploymentId && v.VolumeId == c.Expected.VolumeId
            && v.KeyEpoch == c.Expected.KeyEpoch && v.CatalogRevision == c.Expected.CatalogRevision
            && v.OwnerId == c.IndependentlyPinnedOwner.UserId && !v.IsRetired)))
            throw new InvalidDataException("The supplied V8 cuts do not exactly cover the working authorities.");
        var reports = new List<V8QuiescedLocalPair.VolumeReport>();
        long bytes = 0;
        foreach (var cut in cuts)
        {
            var report = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage, cut.Expected,
                cut.IndependentlyPinnedOwner, ct, budget);
            bytes = checked(bytes + report.CiphertextBytes);
            if (bytes > budget.MaxCiphertextBytes || report.ReferencedCiphertextSetSha256 is not { Length: 64 })
                throw new InvalidDataException("The complete signed pair exceeds its bound or lacks an exact object-set digest.");
            reports.Add(new(cut.Expected, report));
        }
        return reports.ToArray();
    }

    private static StringComparison PathComparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    internal static bool Within(string path, string other) => path.Equals(other, PathComparison)
        || path.StartsWith(Path.TrimEndingDirectorySeparator(other) + Path.DirectorySeparatorChar, PathComparison);

    internal static string RequireDirectory(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) throw new InvalidDataException("An absolute pair directory is required.");
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (!Directory.Exists(full)) throw new InvalidDataException("An existing pair directory is required.");
        for (DirectoryInfo? directory = new(full); directory is not null; directory = directory.Parent)
            RejectLink(directory.FullName);
        return full;
    }

    internal static void RejectLink(string path)
    {
        var entry = Directory.Exists(path) ? (FileSystemInfo)new DirectoryInfo(path) : new FileInfo(path);
        if (entry.LinkTarget is not null || entry.Exists && (entry.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("A verified pair may not traverse a symbolic link.");
    }

    private static void RefuseReadRoot(string path)
    {
        string marker = Path.Combine(Path.GetFullPath(path), Marker);
        RejectLink(marker);
        if (File.Exists(marker))
            throw new InvalidOperationException("The normal V8 read working pair requires its explicit verified read profile.");
    }

    public ValueTask DisposeAsync() => lease.DisposeAsync();
}
