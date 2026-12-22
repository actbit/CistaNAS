using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>
/// Offline-only testable capture/restore primitive for a single signed V8 SQLite/local pair.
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

    internal static Task<V8PairedSnapshotReport> CopyAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default)
        => CopyCoreAsync(detachedDatabase, detachedObjectRoot, newPairDirectory, expected, independentlyPinnedOwner,
            dedicatedWork: false, ct);

    internal static Task<V8PairedSnapshotReport> CopyDedicatedWorkAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default)
        => CopyCoreAsync(detachedDatabase, detachedObjectRoot, newPairDirectory, expected, independentlyPinnedOwner,
            dedicatedWork: true, ct);

    private static async Task<V8PairedSnapshotReport> CopyCoreAsync(
        string detachedDatabase, string detachedObjectRoot, string newPairDirectory,
        V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner, bool dedicatedWork, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(independentlyPinnedOwner);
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
            V8PairedSnapshotReport report;
            await using (var db = new AppDbContext(options))
            {
                if (await db.V8VolumeAuthorities.AsNoTracking().Take(2).CountAsync(ct) != 1)
                    throw new InvalidDataException("This isolated V8 pair requires exactly one volume authority.");
                report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                    db, source, destination, expected, independentlyPinnedOwner, ct);
                var copied = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    db, destination, expected, independentlyPinnedOwner, ct);
                if (copied != report)
                    throw new InvalidDataException("The staged pair did not verify against the exact source snapshot.");
            }

            // Informational only: the expected revision and owner pin are still supplied independently.
            await File.WriteAllTextAsync(Path.Combine(stage, ReceiptFile),
                JsonSerializer.Serialize(new { format = "isolated-v8-sqlite-pair-v1", expected.DeploymentId,
                    expected.VolumeId, expected.KeyEpoch, expected.CatalogRevision, report.Files,
                    report.Objects, report.CiphertextBytes }), ct);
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
            return report;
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

    private static string ConnectionString(string path, SqliteOpenMode mode) =>
        new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString();

    private static bool AtOrUnder(string path, string root)
    {
        string relative = Path.GetRelativePath(root, path);
        return !Path.IsPathRooted(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }
}
