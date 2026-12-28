using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>
/// Offline-only testable capture/restore primitive for explicitly scoped signed V8 SQLite/local pairs.
/// The caller must already have stopped every server, writer and maintenance process and
/// supply caller-owned local paths. This does not take a live lock, activate a restore, or
/// back up legacy volumes, external DBs, key rings, or objects referenced by obsolete history.
/// </summary>
internal static class V8QuiescedLocalPair
{
    internal const string DatabaseFile = "database.sqlite";
    internal const string ObjectsDirectory = "objects";
    internal const string ReceiptFile = "v8-pair.json";
    internal const string DedicatedWorkMarker = ".cistanas-v8-owner-readonly";
    private const long MaxSqliteBytes = 256L * 1024 * 1024;

    // Keep the existing detached pair budget; multi-volume capture shares one
    // SQLite snapshot and does not multiply the aggregate ciphertext limit.
    internal const int MaxPairedVolumes = 8;
    internal sealed record VolumeCut(V8ExpectedSnapshot Expected, V8SlotSignerPin IndependentlyPinnedOwner);
    internal sealed record VolumeReport(V8ExpectedSnapshot Expected, V8PairedSnapshotReport Report);

    internal static async Task<V8PairedSnapshotReport> CopyAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default, V8PairVerificationBudget? budget = null,
        bool includeRetainedDeltaHistory = false)
        => (await CopyCoreAsync(detachedDatabase, detachedObjectRoot, newPairDirectory,
            [new(expected, independentlyPinnedOwner)], dedicatedWork: false, ct, budget, includeRetainedDeltaHistory))[0].Report;

    internal static async Task<V8PairedSnapshotReport> CopyDedicatedWorkAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default, V8PairVerificationBudget? budget = null)
        => (await CopyCoreAsync(detachedDatabase, detachedObjectRoot, newPairDirectory,
            [new(expected, independentlyPinnedOwner)], dedicatedWork: true, ct, budget))[0].Report;

    /// <summary>One stopped SQLite snapshot for the complete, independently
    /// supplied bounded set of volume authorities. No published partial pair and
    /// no implicit inclusion/exclusion of an authority at this DB cut.</summary>
    internal static Task<VolumeReport[]> CopyManyAsync(string detachedDatabase, string detachedObjectRoot,
        string newPairDirectory, IReadOnlyList<VolumeCut> expected, CancellationToken ct = default, V8PairVerificationBudget? budget = null,
        bool includeRetainedDeltaHistory = false)
        => CopyCoreAsync(detachedDatabase, detachedObjectRoot, newPairDirectory, expected, dedicatedWork: false, ct, budget, includeRetainedDeltaHistory);

    private static async Task<VolumeReport[]> CopyCoreAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        IReadOnlyList<VolumeCut> expected, bool dedicatedWork, CancellationToken ct, V8PairVerificationBudget? budget,
        bool includeRetainedDeltaHistory = false)
    {
        var cuts = FreezeCuts(expected);
        if (dedicatedWork && cuts.Length != 1)
            throw new ArgumentException("A dedicated working restore requires exactly one cut.");
        string database = Path.GetFullPath(detachedDatabase);
        string objects = Path.GetFullPath(detachedObjectRoot);
        string pair = Path.TrimEndingDirectorySeparator(Path.GetFullPath(newPairDirectory));
        string parent = Path.GetDirectoryName(pair) ?? throw new ArgumentException("Specify a new pair directory.");
        if (!File.Exists(database) || !Directory.Exists(objects) || !Directory.Exists(parent)
            || File.Exists(pair) || Directory.Exists(pair)
            || AtOrUnder(pair, objects) || AtOrUnder(objects, pair) || AtOrUnder(database, pair))
            throw new ArgumentException("Specify existing detached sources and a separate, absent pair directory.");

        long sourceBytes = new FileInfo(database).Length;
        long walBytes = File.Exists(database + "-wal") ? new FileInfo(database + "-wal").Length : 0;
        if (sourceBytes <= 0 || sourceBytes > MaxSqliteBytes || walBytes > MaxSqliteBytes - sourceBytes)
            throw new InvalidDataException("The isolated SQLite source exceeds the supported size limit.");

        ct.ThrowIfCancellationRequested();
        string stage = Path.Combine(parent, ".v8-pair-tmp-" + Guid.NewGuid().ToString("N"));
        // Pair DB contains Identity and wrapped-key records. On Windows the caller-owned
        // parent must already have a restrictive ACL; on Unix apply owner-only mode here.
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(stage);
        else Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            string stagedDb = Path.Combine(stage, DatabaseFile);
            // SQLite's backup API includes committed pages from the WAL. Never raw-copy DB/WAL files.
            using (var from = new SqliteConnection(ConnectionString(database, SqliteOpenMode.ReadOnly)))
            using (var to = new SqliteConnection(ConnectionString(stagedDb, SqliteOpenMode.ReadWriteCreate)))
            {
                await from.OpenAsync(ct);
                await to.OpenAsync(ct);
                ct.ThrowIfCancellationRequested();
                from.BackupDatabase(to);
            }
            ct.ThrowIfCancellationRequested();
            if (new FileInfo(stagedDb).Length > MaxSqliteBytes)
                throw new InvalidDataException("The staged SQLite snapshot exceeds the supported size limit.");

            var source = new LocalStorageProvider(objects);
            var destination = new LocalStorageProvider(Path.Combine(stage, ObjectsDirectory), enableImmutableCreate: true);
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite(ConnectionString(stagedDb, SqliteOpenMode.ReadOnly)).Options;
            VolumeReport[] reports;
            await using (var db = new AppDbContext(options))
            {
                reports = await CopyVerifiedVolumeSetAsync(db, source, destination, cuts, ct, budget);
                if (includeRetainedDeltaHistory)
                {
                    var history = new LocalStorageProvider(Path.Combine(stage, V8RetainedDeltaHistorySupplement.ObjectsDirectory),
                        enableImmutableCreate: true);
                    var historyReport = await V8RetainedDeltaHistorySupplement.CopyAsync(db, source, destination,
                        history, cuts, reports, budget ?? V8PairVerificationBudget.Default, ct);
                    await File.WriteAllTextAsync(Path.Combine(stage, V8RetainedDeltaHistorySupplement.ReceiptFile),
                        JsonSerializer.Serialize(historyReport), ct);
                }
            }

            // Informational only: the expected revisions and owner pins are
            // still supplied independently. Keep single-pair format unchanged.
            string informational;
            if (cuts.Length == 1)
            {
                var expectedCut = cuts[0].Expected;
                var report = reports[0].Report;
                informational = JsonSerializer.Serialize(new { format = "isolated-v8-sqlite-pair-v1",
                    expectedCut.DeploymentId, expectedCut.VolumeId, expectedCut.KeyEpoch, expectedCut.CatalogRevision,
                    report.Files, report.Objects, report.CiphertextBytes });
            }
            else informational = JsonSerializer.Serialize(new { format = "isolated-v8-sqlite-multi-pair-v1",
                volumes = reports.Select(r => new { r.Expected.DeploymentId, r.Expected.VolumeId, r.Expected.KeyEpoch,
                    r.Expected.CatalogRevision, r.Report.Files, r.Report.Objects, r.Report.CiphertextBytes,
                    r.Report.ReferencedCiphertextSetSha256 }).ToArray() });
            await File.WriteAllTextAsync(Path.Combine(stage, ReceiptFile), informational, ct);
            if (dedicatedWork)
            {
                // Place the stock-startup guard inside verified staging. Publishing the
                // working root by same-parent rename also publishes its role marker.
                // No reachable work root is ever published first and labelled later.
                using var marker = new FileStream(Path.Combine(stage, DedicatedWorkMarker),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None);
                marker.Write("verified working pair"u8);
                marker.Flush(flushToDisk: true);
            }
            ct.ThrowIfCancellationRequested();
            Directory.Move(stage, pair);
            return reports;
        }
        finally
        {
            if (Directory.Exists(stage))
            {
                try { Directory.Delete(stage, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    internal static VolumeCut[] FreezeCuts(IReadOnlyList<VolumeCut> expected)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (expected.Count is < 1 or > MaxPairedVolumes)
            throw new ArgumentException("An exact bounded set of independent V8 volume cuts is required.");
        var cuts = expected.ToArray();
        if (cuts.Any(c => c is null || c.Expected is null || c.IndependentlyPinnedOwner is null)
            || cuts.Select(c => (c.Expected.DeploymentId, c.Expected.VolumeId)).Distinct().Count() != cuts.Length)
            throw new ArgumentException("Each V8 volume and independent owner pin must be supplied exactly once.");
        return cuts;
    }

    /// <summary>Shared stopped-volume-set verification for a detached SQLite or
    /// independently restored PostgreSQL DB. All scopes use the same database
    /// cut and exact object union, with the explicit operator aggregate byte bound (default unchanged).</summary>
    internal static async Task<VolumeReport[]> CopyVerifiedVolumeSetAsync(AppDbContext db,
        IStorageProvider source, IStorageProvider destination, IReadOnlyList<VolumeCut> expected, CancellationToken ct,
        V8PairVerificationBudget? budget = null)
    {
        budget ??= V8PairVerificationBudget.Default;
        var cuts = FreezeCuts(expected);
        var reports = new List<VolumeReport>(cuts.Length);
        var authorities = await db.V8VolumeAuthorities.AsNoTracking().Select(v => new
        {
            v.DeploymentId, v.VolumeId, v.KeyEpoch, v.OwnerId, v.CatalogRevision
        }).Take(MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (authorities.Length != cuts.Length || cuts.Any(c => !authorities.Any(v =>
            v.DeploymentId == c.Expected.DeploymentId && v.VolumeId == c.Expected.VolumeId
            && v.KeyEpoch == c.Expected.KeyEpoch && v.OwnerId == c.IndependentlyPinnedOwner.UserId
            && v.CatalogRevision == c.Expected.CatalogRevision)))
            throw new InvalidDataException("The supplied cuts do not exactly cover the detached V8 volume authorities.");

        // Pre-verify every scope before copying in the multi-volume
        // case; enforce the supplied aggregate bound without growing
        // a partial staged set beyond that bound.
        if (cuts.Length > 1)
        {
            long bytes = 0;
            foreach (var cut in cuts)
            {
                var verified = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    db, source, cut.Expected, cut.IndependentlyPinnedOwner, ct, budget);
                bytes = checked(bytes + verified.CiphertextBytes);
                if (bytes > budget.MaxCiphertextBytes)
                    throw new InvalidDataException("The complete isolated V8 pair exceeds the ciphertext byte bound.");
                reports.Add(new(cut.Expected, verified));
            }
        }
        for (int i = 0; i < cuts.Length; i++)
        {
            var cut = cuts[i];
            // In a multi-volume cut every preverified byte count is a ceiling
            // for that copy, not a fresh budget. A changed source cannot grow
            // a partial staged set beyond the preverified aggregate.
            V8PairedSnapshotReport report;
            if (cuts.Length > 1 && reports[i].Report.CiphertextBytes == 0)
                report = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, source,
                    cut.Expected, cut.IndependentlyPinnedOwner, ct, budget);
            else
            {
                var copyBudget = cuts.Length > 1
                    ? new V8PairVerificationBudget(reports[i].Report.CiphertextBytes, budget.PerVerificationTimeout) : budget;
                report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                    db, source, destination, cut.Expected, cut.IndependentlyPinnedOwner, ct, copyBudget);
            }
            if (cuts.Length > 1 && reports[i].Report != report)
                throw new InvalidDataException("A detached source scope no longer matches its verified cut.");
            if (cuts.Length == 1) reports.Add(new(cut.Expected, report));
            var copied = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                db, destination, cut.Expected, cut.IndependentlyPinnedOwner, ct, budget);
            if (copied != report)
                throw new InvalidDataException("The staged pair did not verify against the exact source snapshot.");
        }
        if (cuts.Length > 1)
        {
            var objectsInStage = await destination.ListAsync(prefix: null, ct: ct);
            if (objectsInStage.Count != reports.Sum(r => r.Report.Objects)
                || objectsInStage.Distinct(StringComparer.Ordinal).Count() != objectsInStage.Count)
                throw new InvalidDataException("The staged object union is not the complete exact referenced set.");
        }

        return reports.ToArray();
    }

    private static string ConnectionString(string path, SqliteOpenMode mode) =>
        new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString();

    private static bool AtOrUnder(string path, string root)
    {
        string relative = Path.GetRelativePath(root, path);
        return !Path.IsPathRooted(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }
}
