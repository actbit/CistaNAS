using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Private stopped-operator status read, not permission to certify/reclaim/quota-credit.
internal static class V8StoppedIndexedStatus
{
    internal enum State { Active, DeadlineElapsed, Expired, Completed }
    internal sealed record Row(Guid FileId, Guid SaveId, long PriorGeneration, State Outcome, int BoundOrdinals,
        int TotalOrdinals, long? CompletedGeneration, long? CurrentDescriptorGeneration, bool IsTombstoned);
    internal enum Refusal
    {
        None, OperatorNotStoppedAndDrained, UnsupportedPlatform, SnapshotScopeMismatch,
        WorkspaceOrPriorNotPrivate, WorkingRoleMissingOrOverlapping, RequiredLeaseMissing,
        LeaseBusyOrUnavailable, LeaseAccessDenied, PriorDatabaseMissing, WorkingDatabaseMissing,
        PriorJournalPresent, WorkingJournalPresent, PriorObjectsMissing, PriorVerificationFailed,
        CurrentAuthorityMismatch, AdmissionLimit, AdmissionMismatch, OrdinalMismatch, ReceiptMismatch,
        IndependentExportPathRequired, ExportSourceRollbackJournal, NativeExportFailed, WorkingObjectsMismatch,
    }
    internal sealed record Inspection(IReadOnlyList<Row>? Rows, Refusal Reason);
    private static Inspection Refuse(Refusal reason) => new(null, reason);
    private const int Ceiling = 256;

    internal static async Task<Inspection> InspectAsync(string workspace, string priorRoot,
        V8ExpectedSnapshot expected, V8ExpectedSnapshot priorExpected, V8SlotSignerPin owner,
        bool operatorConfirmsStoppedAndDrained, TimeProvider? clock = null, CancellationToken ct = default,
        string? freshNativeExportRoot = null, bool includeDescriptorCoordinates = false)
    {
        if (!OperatingSystem.IsLinux()) return Refuse(Refusal.UnsupportedPlatform);
        if (!operatorConfirmsStoppedAndDrained) return Refuse(Refusal.OperatorNotStoppedAndDrained);
        if (expected.DeploymentId != priorExpected.DeploymentId || expected.VolumeId != priorExpected.VolumeId
            || expected.KeyEpoch != priorExpected.KeyEpoch || expected.CatalogRevision < priorExpected.CatalogRevision)
            return Refuse(Refusal.SnapshotScopeMismatch);
        if (!PrivateRoot(workspace) || !PrivateRoot(priorRoot)) return Refuse(Refusal.WorkspaceOrPriorNotPrivate);
        workspace = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspace));
        priorRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(priorRoot));
        string work = Path.Combine(workspace, "serve-pair");
        if (AtOrUnder(work, priorRoot) || AtOrUnder(priorRoot, work) || !PrivateRoot(work)
            || !SafeFile(Path.Combine(work, V8QuiescedLocalPair.DedicatedWorkMarker)))
            return Refuse(Refusal.WorkingRoleMissingOrOverlapping);
        string lockPath = Path.Combine(workspace, "serve-pair.lock");
        if (!SafeFile(lockPath)) return Refuse(Refusal.RequiredLeaseMissing); // Opening an existing lease never writes or creates one.
        FileStream lease;
        try { lease = new FileStream(lockPath, FileMode.Open, FileAccess.Read, FileShare.None); }
        catch (IOException) { return Refuse(Refusal.LeaseBusyOrUnavailable); }
        catch (UnauthorizedAccessException) { return Refuse(Refusal.LeaseAccessDenied); }
        await using (lease)
        {
            string previous = Path.Combine(priorRoot, V8QuiescedLocalPair.DatabaseFile);
            string current = Path.Combine(work, V8QuiescedLocalPair.DatabaseFile);
            string priorObjects = Path.Combine(priorRoot, V8QuiescedLocalPair.ObjectsDirectory);
            if (!SafeFile(previous)) return Refuse(Refusal.PriorDatabaseMissing);
            if (!SafeFile(current)) return Refuse(Refusal.WorkingDatabaseMissing);
            if (!Directory.Exists(priorObjects) || new DirectoryInfo(priorObjects).LinkTarget is not null)
                return Refuse(Refusal.PriorObjectsMissing);
            string? exportObjects = null;
            string? originalWorkObjects = null;
            if (freshNativeExportRoot is null)
            {
                if (!QuiescentSqlite(previous)) return Refuse(Refusal.PriorJournalPresent);
                if (!QuiescentSqlite(current)) return Refuse(Refusal.WorkingJournalPresent);
            }
            else
            {
                // The original work lease stays held; no lease or role is invented in the exports.
                if (!Path.IsPathFullyQualified(freshNativeExportRoot)) return Refuse(Refusal.IndependentExportPathRequired);
                string export = Path.TrimEndingDirectorySeparator(Path.GetFullPath(freshNativeExportRoot));
                if (!string.Equals(Path.GetDirectoryName(export), workspace, StringComparison.Ordinal)
                    || AtOrUnder(export, priorRoot) || AtOrUnder(priorRoot, export)
                    || File.Exists(export) || Directory.Exists(export) || new FileInfo(export).LinkTarget is not null)
                    return Refuse(Refusal.IndependentExportPathRequired);
                // Archive is never opened as a WAL database by this path. Require a
                // provisioned, normalized independent copy before SQLite opens it.
                if (!QuiescentSqlite(previous) || !IsRollbackModeHeader(previous))
                    return Refuse(Refusal.PriorJournalPresent);
                if (File.Exists(current + "-journal"))
                    return Refuse(Refusal.ExportSourceRollbackJournal);
                string previousDir = Path.Combine(export, "prior");
                string currentDir = Path.Combine(export, "working");
                originalWorkObjects = Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory);
                if (!Directory.Exists(originalWorkObjects) || new DirectoryInfo(originalWorkObjects).LinkTarget is not null)
                    return Refuse(Refusal.WorkingObjectsMismatch);
                try
                {
                    Directory.CreateDirectory(previousDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    Directory.CreateDirectory(currentDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                    previous = NativeExport(previous, previousDir);
                    current = NativeExport(current, currentDir);
                    exportObjects = Path.Combine(previousDir, V8QuiescedLocalPair.ObjectsDirectory);
                }
                catch (IOException) { return Refuse(Refusal.NativeExportFailed); }
                catch (SqliteException) { return Refuse(Refusal.NativeExportFailed); }
                if (!QuiescentSqlite(previous)) return Refuse(Refusal.PriorJournalPresent);
                if (!QuiescentSqlite(current)) return Refuse(Refusal.WorkingJournalPresent);
            }
            try
            {
                await using var pair = Open(previous);
                var priorStorage = new LocalStorageProvider(priorObjects);
                if (exportObjects is null)
                    _ = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(pair, priorStorage, priorExpected, owner, ct);
                else
                {
                    var exportStorage = new LocalStorageProvider(exportObjects, enableImmutableCreate: true);
                    var copied = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                        pair, priorStorage, exportStorage, priorExpected, owner, ct);
                    var independentlyRead = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                        pair, exportStorage, priorExpected, owner, ct);
                    if (copied != independentlyRead) return Refuse(Refusal.PriorVerificationFailed);
                }
            }
            catch (InvalidDataException) { return Refuse(Refusal.PriorVerificationFailed); }

            await using var db = Open(current);
            await db.Database.OpenConnectionAsync(ct);
            var connection = (SqliteConnection)db.Database.GetDbConnection();
            await using var snapshot = connection.BeginTransaction(deferred: true);
            await db.Database.UseTransactionAsync(snapshot, ct);
            var authority = await db.V8VolumeAuthorities.AsNoTracking()
                .SingleOrDefaultAsync(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId
                    && a.OwnerId == owner.UserId && a.KeyEpoch == expected.KeyEpoch && !a.IsRetired
                    && a.CatalogRevision == expected.CatalogRevision, ct);
            if (authority is null || authority.ProtocolVersion != V8OwnerPasswordBootstrap.ProtocolVersion
                || await db.V8VolumeAuthorities.AsNoTracking().CountAsync(ct) != 1
                || await db.Users.AsNoTracking().CountAsync(ct) != 1) return Refuse(Refusal.CurrentAuthorityMismatch);

            var entries = await db.Set<V8UploadAdmissionRecord>().AsNoTracking()
                .Where(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
                .OrderBy(a => a.FileId).ThenBy(a => a.SaveId).Take(Ceiling + 1).ToListAsync(ct);
            if (entries.Count > Ceiling) return Refuse(Refusal.AdmissionLimit);
            long now = (clock ?? TimeProvider.System).GetUtcNow().ToUnixTimeMilliseconds();
            var result = new List<Row>(entries.Count);
            foreach (var anchor in entries)
            {
                if (anchor.OwnerId != owner.UserId || anchor.KeyEpoch != expected.KeyEpoch
                    || anchor.FileId == Guid.Empty || anchor.SaveId == Guid.Empty
                    || anchor.IntentSha256.Length != 32 || anchor.ExpectedGeneration is < 0 or long.MaxValue
                    || anchor.ChunkCount is < 1 or > 4 || anchor.ChunkLayout.Length != anchor.ChunkCount * sizeof(int)
                    || anchor.ReservedBytes is < 1 or > 4 * 1024 * 1024 || anchor.ExpiresAtUnixMilliseconds <= 0) return Refuse(Refusal.AdmissionMismatch);
                var ordinals = await db.Set<V8UploadOrdinalRecord>().AsNoTracking()
                    .Where(x => x.DeploymentId == anchor.DeploymentId && x.VolumeId == anchor.VolumeId
                        && x.FileId == anchor.FileId && x.SaveId == anchor.SaveId).Take(5).ToListAsync(ct);
                if (ordinals.Count > anchor.ChunkCount
                    || ordinals.Any(x => x.Ordinal < 0 || x.Ordinal >= anchor.ChunkCount || x.CiphertextSha256.Length != 32
                        || x.Length != System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(anchor.ChunkLayout.AsSpan(x.Ordinal * 4))))
                    return Refuse(Refusal.OrdinalMismatch);
                var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking()
                    .SingleOrDefaultAsync(x => x.DeploymentId == anchor.DeploymentId && x.VolumeId == anchor.VolumeId
                        && x.FileId == anchor.FileId && x.SaveId == anchor.SaveId, ct);
                if (receipt is not null && (receipt.OwnerId != owner.UserId || receipt.KeyEpoch != anchor.KeyEpoch
                    || receipt.ExpectedGeneration != anchor.ExpectedGeneration || receipt.IntentSha256.Length != 32
                    || receipt.CompletedGeneration != anchor.ExpectedGeneration + 1 || ordinals.Count != anchor.ChunkCount
                    || !await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(f =>
                        f.DeploymentId == anchor.DeploymentId && f.VolumeId == anchor.VolumeId && f.FileId == anchor.FileId
                        && f.Volume.OwnerId == anchor.OwnerId && f.KeyEpoch == anchor.KeyEpoch
                        && f.Generation >= anchor.ExpectedGeneration + 1, ct)))
                    return Refuse(Refusal.ReceiptMismatch);
                if (originalWorkObjects is not null && receipt is null)
                {
                    var scope = new V8FileDekContext(anchor.DeploymentId, anchor.VolumeId, anchor.FileId, anchor.KeyEpoch);
                    // Bind observed staged objects to only that original working object root.
                    // A bound ordinal can legitimately have no object yet; do not infer publication.
                    foreach (var part in ordinals)
                    {
                        string key = V8StagedObjectManifest.ObjectKey(scope, anchor.SaveId, part.Ordinal);
                        string objectPath = Path.Combine(originalWorkObjects, key);
                        for (DirectoryInfo? d = new FileInfo(objectPath).Directory; d is not null
                            && AtOrUnder(d.FullName, originalWorkObjects); d = d.Parent)
                            if (d.LinkTarget is not null) return Refuse(Refusal.WorkingObjectsMismatch);
                        if (new FileInfo(objectPath).LinkTarget is not null) return Refuse(Refusal.WorkingObjectsMismatch);
                        if (!File.Exists(objectPath)) continue;
                        await using var staged = File.OpenRead(objectPath);
                        if (staged.Length != part.Length || staged.Length > V8StagedObjectManifest.MaxChunkBytes
                            || !CryptographicOperations.FixedTimeEquals(
                                await SHA256.HashDataAsync(staged, ct), part.CiphertextSha256))
                            return Refuse(Refusal.WorkingObjectsMismatch);
                    }
                }
                State state = receipt is not null ? State.Completed : anchor.IsExpired ? State.Expired
                    : anchor.ExpiresAtUnixMilliseconds <= now ? State.DeadlineElapsed : State.Active;
                long? descriptorGeneration = null;
                bool tombstoned = false;
                if (includeDescriptorCoordinates)
                {
                    descriptorGeneration = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
                        .Where(f => f.DeploymentId == anchor.DeploymentId && f.VolumeId == anchor.VolumeId
                            && f.FileId == anchor.FileId && f.Volume.OwnerId == owner.UserId
                            && f.KeyEpoch == expected.KeyEpoch)
                        .Select(f => (long?)f.Generation).SingleOrDefaultAsync(ct);
                    tombstoned = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(
                        t => t.DeploymentId == anchor.DeploymentId && t.VolumeId == anchor.VolumeId
                            && t.FileId == anchor.FileId, ct);
                }
                result.Add(new(anchor.FileId, anchor.SaveId, anchor.ExpectedGeneration, state,
                    ordinals.Count, anchor.ChunkCount, receipt?.CompletedGeneration, descriptorGeneration, tombstoned));
            }
            return new(result.AsReadOnly(), Refusal.None);
        }
    }

    private static string NativeExport(string source, string destinationDirectory)
    {
        string file = Path.Combine(destinationDirectory, V8QuiescedLocalPair.DatabaseFile);
        if (File.Exists(file)) throw new IOException("A fresh native export is required.");
        using var from = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = source, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        using var to = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = file, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        from.Open();
        to.Open();
        from.BackupDatabase(to);
        using var onlyDestination = to.CreateCommand();
        onlyDestination.CommandText = "PRAGMA journal_mode=DELETE";
        if (!string.Equals(onlyDestination.ExecuteScalar() as string, "delete", StringComparison.OrdinalIgnoreCase))
            throw new IOException("The independent export could not be normalized.");
        return file;
    }

    private static bool IsRollbackModeHeader(string database)
    {
        // SQLite file format header offsets 18/19: 1 = rollback journal, 2 = WAL.
        Span<byte> header = stackalloc byte[20];
        try
        {
            using var file = File.OpenRead(database);
            file.ReadExactly(header);
            return header[..16].SequenceEqual("SQLite format 3\0"u8) && header[18] == 1 && header[19] == 1;
        }
        catch (IOException) { return false; }
    }

    private static AppDbContext Open(string path)
        => new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(new SqliteConnectionStringBuilder
            // Safe only after rejecting sidecars and taking the cooperating lease /
            // independently detached prior contract. SQLite need not create sidecars to inspect.
            { DataSource = new Uri(path).AbsoluteUri + "?immutable=1", Mode = SqliteOpenMode.ReadOnly,
                Pooling = false }.ToString()).Options);

    private static bool QuiescentSqlite(string path)
        => SafeFile(path) && !File.Exists(path + "-wal") && !File.Exists(path + "-shm") && !File.Exists(path + "-journal");

    private static bool SafeFile(string path) => File.Exists(path) && new FileInfo(path).LinkTarget is null;
    private static bool PrivateRoot(string path)
    {
        if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(path) || !Directory.Exists(path)) return false;
        for (DirectoryInfo? item = new(Path.GetFullPath(path)); item is not null; item = item.Parent)
            if (item.LinkTarget is not null) return false;
        return (File.GetUnixFileMode(path) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) == 0;
    }
    private static bool AtOrUnder(string path, string root)
        => path == root || path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal);
}
