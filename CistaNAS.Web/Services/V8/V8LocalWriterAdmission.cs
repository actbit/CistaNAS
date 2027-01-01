using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace CistaNAS.Web.Services.V8;

/// <summary>Durable, non-expiring two-sided admission for an isolated local V8 pair.
/// Preparation requires independently verified stopped source/candidate copies.
/// This primitive does not activate HTTP writers, certify external process stop,
/// automatically recover a crashed or partially acquired claim, or reclaim objects.</summary>
internal static class V8LocalWriterAdmission
{
    internal const string RoleMarker = ".cistanas-v8-local-writer";
    private const string RoleVersion = "v8-local-writer-v1";
    private const long MaxDatabaseBytes = 256L * 1024 * 1024;

    internal sealed record State(Guid DeploymentId, string StorageIdentitySha256, string VerifiedOwnerSetSha256,
        string VerifiedCutSha256, Guid? WriterId, Guid Revision);
    internal sealed record Claim(string Root, State Active, V8SequentialWriterDrain Drain);
    private sealed record CheckedCut(string OwnerSet, string Cut);

    internal static async Task PrepareStoppedAsync(string sourceRoot, string workRoot,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts, bool allWritersStoppedAndSourceRetained,
        V8PairVerificationBudget budget, CancellationToken ct = default)
    {
        if (!allWritersStoppedAndSourceRetained)
            throw new InvalidOperationException("Preparation requires independently stopped and retained pairs.");
        string source = V8NormalReadAdmission.RequireDirectory(sourceRoot);
        string work = V8NormalReadAdmission.RequireDirectory(workRoot);
        if (V8NormalReadAdmission.Within(source, work) || V8NormalReadAdmission.Within(work, source))
            throw new InvalidDataException("The retained source and candidate must be independent.");
        RefuseExistingRole(source); RefuseExistingRole(work);
        var cuts = Freeze(suppliedCuts);
        await using var retainedDb = Open(source, readOnly: true);
        await using var db = Open(work, readOnly: false);
        var retained = Storage(source);
        var storage = Storage(work);
        if (await ReadDbAsync(retainedDb, ct) is not null || await ReadDbAsync(db, ct) is not null
            || await retained.ReadV8WriterAdmissionAsync(ct) is not null || await storage.ReadV8WriterAdmissionAsync(ct) is not null)
            throw new InvalidDataException("An existing or copied writer claim requires explicit stopped recovery.");
        var sourceCut = await VerifyAsync(source, cuts, budget, ct);
        var workCut = await VerifyAsync(work, cuts, budget, ct);
        if (sourceCut != workCut) throw new InvalidDataException("The independent V8 authority cuts differ.");
        await CreateRoleMarkerAsync(work, ct);
        var state = new State(cuts[0].Expected.DeploymentId, StorageDigest(storage), workCut.OwnerSet,
            workCut.Cut, null, Guid.NewGuid());
        db.Set<V8LocalWriterAdmissionRecord>().Add(ToRecord(state));
        await db.SaveChangesAsync(ct);
        if (!await storage.CompareExchangeV8WriterAdmissionAsync(null, Encode(state), ct)
            || !await BothMatchAsync(db, storage, state, ct))
            throw new InvalidDataException("V8 writer preparation is incomplete; serving remains refused.");
    }

    internal sealed record Inspection(State DatabaseAdmission, bool StorageMatches);

    internal static async Task<Inspection> InspectStoppedAsync(string root, bool allWritersStopped, CancellationToken ct)
    {
        if (!allWritersStopped) throw new InvalidOperationException("Explicit external stop is required.");
        string work = await RequireRoleAsync(root, ct);
        await using var db = Open(work, readOnly: true);
        var stored = await ReadDbAsync(db, ct) ?? throw new InvalidDataException("The durable writer admission is missing.");
        var storage = Storage(work);
        return new(stored, stored.StorageIdentitySha256 == StorageDigest(storage) && await BothMatchAsync(db, storage, stored, ct));
    }

    /// <summary>Rebind a NEW independent stopped copy of a retained matching
    /// actively claimed (but externally stopped) source. Never clear its source claim, overwrite an earlier
    /// pair, or treat a mismatched source as recoverable. Both source and copy
    /// must independently verify the exact current signed V8 authority cut.</summary>
    internal static async Task RebindStoppedCandidateAsync(string sourceRoot, string candidateRoot,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts, Guid? expectedWriterId, Guid expectedRevision,
        bool allWritersStoppedAndSourceRetained, V8PairVerificationBudget budget, CancellationToken ct = default)
    {
        if (!allWritersStoppedAndSourceRetained || expectedRevision == Guid.Empty || expectedWriterId is not Guid writer || writer == Guid.Empty)
            throw new InvalidOperationException("Exact independently stopped and retained source authority is required.");
        string source = await RequireRoleAsync(sourceRoot, ct);
        string candidate = V8NormalReadAdmission.RequireDirectory(candidateRoot);
        if (V8NormalReadAdmission.Within(source, candidate) || V8NormalReadAdmission.Within(candidate, source))
            throw new InvalidDataException("Recovery requires a separate new candidate, never the retained source.");
        RefuseExistingRole(candidate);
        var cuts = Freeze(suppliedCuts);
        await using var retainedDb = Open(source, readOnly: true);
        await using var candidateDb = Open(candidate, readOnly: false);
        var retained = Storage(source);
        var storage = Storage(candidate);
        var old = await ReadDbAsync(retainedDb, ct);
        if (old is null || old.WriterId != expectedWriterId || old.Revision != expectedRevision
            || old.DeploymentId != cuts[0].Expected.DeploymentId || old.StorageIdentitySha256 != StorageDigest(retained)
            || !await BothMatchAsync(retainedDb, retained, old, ct) || await ReadDbAsync(candidateDb, ct) != old
            || await storage.ReadV8WriterAdmissionAsync(ct) is not null)
            throw new InvalidDataException("The exact retained matching claim and unprepared independent database copy are required.");
        var retainedCut = await VerifyAsync(source, cuts, budget, ct);
        var candidateCut = await VerifyAsync(candidate, cuts, budget, ct);
        if (retainedCut != candidateCut || candidateCut.OwnerSet != old.VerifiedOwnerSetSha256)
            throw new InvalidDataException("The stopped signed recovery authority cuts differ.");
        // Source is still retained and blocked; only the distinct verified copy
        // receives a new closed binding after durable role marking.
        await CreateRoleMarkerAsync(candidate, ct);
        var closed = old with { WriterId = null, Revision = Guid.NewGuid(), StorageIdentitySha256 = StorageDigest(storage),
            VerifiedCutSha256 = candidateCut.Cut };
        if (!await ChangeDbAsync(candidateDb, old, closed, ct)
            || !await storage.CompareExchangeV8WriterAdmissionAsync(null, Encode(closed), ct)
            || !await BothMatchAsync(candidateDb, storage, closed, ct) || !await BothMatchAsync(retainedDb, retained, old, ct))
            throw new InvalidDataException("Recovery binding was incomplete; do not serve either uncertain pair.");
    }

    private static async Task CreateRoleMarkerAsync(string root, CancellationToken ct)
    {
        string marker = Path.Combine(root, RoleMarker);
        V8NormalReadAdmission.RejectLink(marker);
        // Written first and never silently deleted: any interrupted
        // preparation/rebinding stays blocked from ordinary startup.
        await using var role = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await role.WriteAsync(Encoding.UTF8.GetBytes(RoleVersion), ct);
        role.Flush(flushToDisk: true);
    }

    internal static async Task<Claim?> TryAcquireStoppedAsync(string workRoot,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts, bool allPreviousWritersStopped,
        V8PairVerificationBudget budget, CancellationToken ct = default)
    {
        if (!allPreviousWritersStopped) return null;
        string work = await RequireRoleAsync(workRoot, ct);
        var cuts = Freeze(suppliedCuts);
        await using var db = Open(work, readOnly: false);
        var storage = Storage(work);
        var state = await ReadDbAsync(db, ct);
        if (state is null || state.WriterId is not null || state.DeploymentId != cuts[0].Expected.DeploymentId
            || state.StorageIdentitySha256 != StorageDigest(storage) || !await BothMatchAsync(db, storage, state, ct))
            return null;
        var checkedCut = await VerifyAsync(work, cuts, budget, ct);
        if (state.VerifiedOwnerSetSha256 != checkedCut.OwnerSet || state.VerifiedCutSha256 != checkedCut.Cut)
            return null;
        var active = state with { WriterId = Guid.NewGuid(), Revision = Guid.NewGuid() };
        if (!await ChangeDbAsync(db, state, active, ct)) return null;
        // Do not roll back a possibly partially acquired durable DB claim. A
        // mismatch or ambiguous provider response must remain blocked.
        if (!await storage.CompareExchangeV8WriterAdmissionAsync(Encode(state), Encode(active), ct)
            || !await BothMatchAsync(db, storage, active, ct)) return null;
        return new(work, active, new V8SequentialWriterDrain());
    }

    internal static async Task<bool> TryCloseAfterDrainingAsync(Claim claim,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedFinalCuts, V8PairVerificationBudget budget,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(claim);
        // The same drain must guard every route/provider operation that uses
        // this claim. Cancellation stops admission but never pretends I/O ended.
        await claim.Drain.StopAndDrainAsync(ct);
        string root = await RequireRoleAsync(claim.Root, ct);
        var cuts = Freeze(suppliedFinalCuts);
        var active = claim.Active;
        await using var db = Open(root, readOnly: false);
        var storage = Storage(root);
        if (active.WriterId is null || V8SlotHistoryMaintenance.IsWriter(active.WriterId) || active.DeploymentId != cuts[0].Expected.DeploymentId
            || active.StorageIdentitySha256 != StorageDigest(storage) || !await BothMatchAsync(db, storage, active, ct))
            return false;
        // Signed verification rejects incomplete/unclassified save history.
        // Do not release an admission after a failed verification.
        var checkedCut = await VerifyAsync(root, cuts, budget, ct);
        if (checkedCut.OwnerSet != active.VerifiedOwnerSetSha256) return false;
        var closed = active with { WriterId = null, Revision = Guid.NewGuid(), VerifiedCutSha256 = checkedCut.Cut };
        if (!await ChangeDbAsync(db, active, closed, ct)) return false;
        return await storage.CompareExchangeV8WriterAdmissionAsync(Encode(active), Encode(closed), ct)
            && await BothMatchAsync(db, storage, closed, ct);
    }

    internal static async Task<V8QuiescedLocalPair.VolumeCut[]> ReadCurrentPinnedCutsAsync(string workRoot,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> pinnedOwners, CancellationToken ct)
    {
        string root = await RequireRoleAsync(workRoot, ct);
        var pins = Freeze(pinnedOwners);
        await using var db = Open(root, readOnly: true);
        var actual = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (pins.Length != actual.Length) throw new InvalidDataException("The prepared local writer authority set changed.");
        return pins.Select(pin =>
        {
            var scope = actual.SingleOrDefault(v => v.DeploymentId == pin.Expected.DeploymentId && v.VolumeId == pin.Expected.VolumeId
                && v.OwnerId == pin.IndependentlyPinnedOwner.UserId && v.KeyEpoch == pin.Expected.KeyEpoch
                && v.ProtocolVersion == 8 && !v.IsRetired);
            if (scope?.CatalogRevision is not long revision || revision < 0 || revision > V8PairedSnapshotVerifier.MaxReceipts)
                throw new InvalidDataException("The pinned local writer authority is unavailable.");
            return pin with { Expected = pin.Expected with { CatalogRevision = revision } };
        }).ToArray();
    }

    // No generic ordinary profile may use a prepared/claimed local V8 writer root.
    // This guard performs a read-only probe of the configured existing local DB.
    // An old schema without the admission table is not a prepared V8 writer.
    internal static void RefuseOrdinaryStartup(CistaNasOptions options)
    {
        RefuseOrdinaryRootMarkers(options);
        RefuseOrdinaryDatabaseClaim(options);
    }

    // Cheap role checks before any other operator/profile admission. In particular,
    // do not open a SQLite WAL database just to reject an already misbound store:
    // even SQLite read-only opens may create coordination sidecars.
    internal static void RefuseOrdinaryRootMarkers(CistaNasOptions options)
    {
        if (V8StandardLocalSetupIntent.Exists(options.DataRoot))
            throw new InvalidOperationException("An existing standard local setup intent requires verified standard admission.");
        RefuseWriterRootMarker(options.DataRoot);
        if (string.Equals(options.Database.Provider, "sqlite", StringComparison.OrdinalIgnoreCase))
            RefuseWriterRootMarker(Path.GetDirectoryName(Path.GetFullPath(options.Database.ConnectionString
                ?? Path.Combine(options.DataRoot, "cista.db")))!);
    }

    // Call only after the existing storage-side admission checks, but before
    // starting any ordinary database initialization or mutating service.
    internal static void RefuseOrdinaryDatabaseClaim(CistaNasOptions options)
    {
        if (!string.Equals(options.Database.Provider, "sqlite", StringComparison.OrdinalIgnoreCase)) return;
        string path = Path.GetFullPath(options.Database.ConnectionString ?? Path.Combine(options.DataRoot, "cista.db"));
        if (!File.Exists(path)) return;
        using var connection = new SqliteConnection(ConnectionString(path, readOnly: true));
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='V8LocalWriterAdmissions'";
        if (Convert.ToInt64(cmd.ExecuteScalar()) == 0) return;
        cmd.CommandText = "SELECT EXISTS(SELECT 1 FROM V8LocalWriterAdmissions)";
        if (Convert.ToInt64(cmd.ExecuteScalar()) != 0)
            throw new InvalidOperationException("An existing durable V8 writer claim requires explicit writer admission or verified recovery.");
    }

    internal static void RefuseWriterRootMarker(string root)
    {
        string marker = Path.Combine(Path.GetFullPath(root), RoleMarker);
        V8NormalReadAdmission.RejectLink(marker);
        if (File.Exists(marker)) throw new InvalidOperationException("An explicit V8 writer pair cannot use ordinary startup.");
        string storageMarker = Path.Combine(Path.GetFullPath(root), V8QuiescedLocalPair.ObjectsDirectory, LocalStorageProvider.V8WriterAdmissionKey);
        V8NormalReadAdmission.RejectLink(storageMarker);
        if (File.Exists(storageMarker)) throw new InvalidOperationException("A prepared V8 object root cannot use ordinary startup.");
    }
    private static void RefuseExistingRole(string root)
    {
        RefuseWriterRootMarker(root);
        foreach (string name in new[] { V8NormalReadAdmission.Marker, V8QuiescedLocalPair.DedicatedWorkMarker })
        {
            string path = Path.Combine(root, name);
            V8NormalReadAdmission.RejectLink(path);
            if (File.Exists(path)) throw new InvalidDataException("A marked read-only root cannot be promoted to writer.");
        }
    }
    private static async Task<string> RequireRoleAsync(string root, CancellationToken ct)
    {
        string path = V8NormalReadAdmission.RequireDirectory(root);
        string marker = Path.Combine(path, RoleMarker);
        V8NormalReadAdmission.RejectLink(marker);
        if (!File.Exists(marker) || new FileInfo(marker).Length != RoleVersion.Length
            || await File.ReadAllTextAsync(marker, ct) != RoleVersion)
            throw new InvalidDataException("The exact durable local V8 writer role is required.");
        foreach (string name in new[] { V8NormalReadAdmission.Marker, V8QuiescedLocalPair.DedicatedWorkMarker })
        {
            string readMarker = Path.Combine(path, name);
            V8NormalReadAdmission.RejectLink(readMarker);
            if (File.Exists(readMarker)) throw new InvalidDataException("Conflicting V8 working roles.");
        }
        return path;
    }
    private static V8QuiescedLocalPair.VolumeCut[] Freeze(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts)
    {
        ArgumentNullException.ThrowIfNull(cuts);
        if (cuts.Count < 1 || cuts.Count > V8QuiescedLocalPair.MaxPairedVolumes)
            throw new InvalidDataException("The bounded, complete V8 owner set is required.");
        var copy = cuts.OrderBy(c => c.Expected.VolumeId).ToArray();
        if (copy.Select(c => c.Expected.VolumeId).Distinct().Count() != copy.Length || copy.Any(c =>
            c.Expected.DeploymentId == Guid.Empty || c.Expected.DeploymentId != copy[0].Expected.DeploymentId
            || c.Expected.VolumeId == Guid.Empty || c.Expected.KeyEpoch != 1
            || c.Expected.CatalogRevision < 0 || c.Expected.CatalogRevision > V8PairedSnapshotVerifier.MaxReceipts
            || c.IndependentlyPinnedOwner.UserId.Length is < 1 or > 256 || !IsDigest(c.IndependentlyPinnedOwner.Fingerprint)))
            throw new InvalidDataException("Invalid or mismatched complete stopped V8 owner set.");
        return copy;
    }
    private static LocalStorageProvider Storage(string root)
        => new(V8NormalReadAdmission.RequireDirectory(Path.Combine(root, V8QuiescedLocalPair.ObjectsDirectory)), enableImmutableCreate: true);
    internal static AppDbContext Open(string root, bool readOnly)
        => OpenDatabase(Path.Combine(root, V8QuiescedLocalPair.DatabaseFile), readOnly);

    internal static AppDbContext OpenDatabase(string path, bool readOnly)
    {
        V8NormalReadAdmission.RejectLink(path);
        if (!File.Exists(path)) throw new InvalidDataException("The stopped V8 database is missing.");
        return new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(ConnectionString(path, readOnly),
            x => x.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);
    }
    private static string ConnectionString(string path, bool readOnly) => new SqliteConnectionStringBuilder
        { DataSource = path, Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
    private static string StorageDigest(LocalStorageProvider storage) => Digest(Encoding.UTF8.GetBytes(storage.RecoveryIdentity));
    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    private static bool IsDigest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static byte[] Encode(State state) => JsonSerializer.SerializeToUtf8Bytes(state);
    private static V8LocalWriterAdmissionRecord ToRecord(State state) => new()
    {
        DeploymentId = state.DeploymentId, StorageIdentitySha256 = state.StorageIdentitySha256,
        VerifiedOwnerSetSha256 = state.VerifiedOwnerSetSha256, VerifiedCutSha256 = state.VerifiedCutSha256,
        WriterId = state.WriterId, Revision = state.Revision,
    };
    private static async Task<State?> ReadDbAsync(AppDbContext db, CancellationToken ct)
    {
        var rows = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().Take(2).ToArrayAsync(ct);
        if (rows.Length == 0) return null;
        if (rows.Length != 1 || rows[0].Key != V8LocalWriterAdmissionRecord.PrimaryKey)
            throw new InvalidDataException("Invalid durable V8 writer admission cardinality.");
        var r = rows[0];
        if (r.DeploymentId == Guid.Empty || r.Revision == Guid.Empty || r.WriterId == Guid.Empty
            || !IsDigest(r.StorageIdentitySha256) || !IsDigest(r.VerifiedOwnerSetSha256) || !IsDigest(r.VerifiedCutSha256))
            throw new InvalidDataException("Invalid durable V8 writer admission shape.");
        return new(r.DeploymentId, r.StorageIdentitySha256, r.VerifiedOwnerSetSha256, r.VerifiedCutSha256, r.WriterId, r.Revision);
    }
    private static async Task<bool> BothMatchAsync(AppDbContext db, LocalStorageProvider storage, State expected, CancellationToken ct)
        => await ReadDbAsync(db, ct) == expected && (await storage.ReadV8WriterAdmissionAsync(ct)) is { } bytes
            && bytes.AsSpan().SequenceEqual(Encode(expected));
    private static async Task<bool> ChangeDbAsync(AppDbContext db, State expected, State next, CancellationToken ct)
        => await db.Set<V8LocalWriterAdmissionRecord>().Where(r => r.Key == V8LocalWriterAdmissionRecord.PrimaryKey
            && r.DeploymentId == expected.DeploymentId && r.StorageIdentitySha256 == expected.StorageIdentitySha256
            && r.VerifiedOwnerSetSha256 == expected.VerifiedOwnerSetSha256 && r.VerifiedCutSha256 == expected.VerifiedCutSha256
            && r.WriterId == expected.WriterId && r.Revision == expected.Revision)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.WriterId, next.WriterId).SetProperty(r => r.Revision, next.Revision)
                .SetProperty(r => r.StorageIdentitySha256, next.StorageIdentitySha256)
                .SetProperty(r => r.VerifiedCutSha256, next.VerifiedCutSha256), ct) == 1;

    private static async Task<CheckedCut> VerifyAsync(string root, V8QuiescedLocalPair.VolumeCut[] cuts,
        V8PairVerificationBudget budget, CancellationToken ct)
    {
        var report = await V8NormalReadAdmission.VerifyPairAsync(root, cuts, budget, ct);
        var ownerSet = Digest(JsonSerializer.SerializeToUtf8Bytes(cuts.Select(c => new
        {
            c.Expected.DeploymentId, c.Expected.VolumeId, c.Expected.KeyEpoch,
            c.IndependentlyPinnedOwner.UserId, c.IndependentlyPinnedOwner.Fingerprint,
        }).ToArray()));
        // In addition to the verified encrypted object set, bind the complete
        // logical V8 database rows (namespace, signed histories, grants, wraps,
        // identity, descriptors), not merely counts or physical SQLite pages.
        string logicalDb = await LogicalV8RowsDigestAsync(root, ct);
        string cut = Digest(JsonSerializer.SerializeToUtf8Bytes(new
        {
            OwnerSet = ownerSet, LogicalDb = logicalDb,
            Volumes = report.Select(r => new { r.Expected, r.Report.CatalogRevision, r.Report.Files,
                r.Report.CompletedReceipts, r.Report.Objects, r.Report.CiphertextBytes,
                r.Report.ReferencedCiphertextSetSha256 }).ToArray(),
        }));
        return new(ownerSet, cut);
    }
    private static Task<string> LogicalV8RowsDigestAsync(string root, CancellationToken ct)
        => LogicalV8RowsDigestForDatabaseAsync(Path.Combine(root, V8QuiescedLocalPair.DatabaseFile), ct);

    internal static Task<string> LogicalV8RowsDigestForDatabaseAsync(string path, CancellationToken ct)
        => LogicalRowsDigestForDatabaseAsync(path, includeLegacy: false, ct);

    internal static Task<string> LogicalMixedRowsDigestForDatabaseAsync(string path, CancellationToken ct)
        => LogicalRowsDigestForDatabaseAsync(path, includeLegacy: true, ct);

    private static async Task<string> LogicalRowsDigestForDatabaseAsync(string path, bool includeLegacy, CancellationToken ct)
    {
        V8NormalReadAdmission.RejectLink(path); V8NormalReadAdmission.RejectLink(path + "-wal");
        long bytes = new FileInfo(path).Length, wal = File.Exists(path + "-wal") ? new FileInfo(path + "-wal").Length : 0;
        if (bytes <= 0 || bytes > MaxDatabaseBytes || wal > MaxDatabaseBytes - bytes)
            throw new InvalidDataException("The stopped V8 database exceeds the bounded digest limit.");
        await using var modelDb = OpenDatabase(path, readOnly: true);
        await using var connection = new SqliteConnection(ConnectionString(path, readOnly: true));
        await connection.OpenAsync(ct);
        // One consistent read-only SQLite snapshot for every logical table.
        await using var transaction = connection.BeginTransaction(deferred: true);
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long total = 0;
        if (includeLegacy)
        {
            // Every ordinary SQLite table, including legacy data, account
            // state, migration metadata and autoincrement state, is part of
            // this independent mixed cut. Only the changing writer claim row
            // is omitted, and its exact markers are checked separately.
            var tables = new List<(string Name, string Schema)>();
            await using (var schema = connection.CreateCommand())
            {
                schema.Transaction = transaction;
                schema.CommandText = "SELECT name, sql FROM sqlite_master WHERE type='table' AND name <> 'V8LocalWriterAdmissions' ORDER BY name COLLATE BINARY";
                await using var rows = await schema.ExecuteReaderAsync(ct);
                while (await rows.ReadAsync(ct))
                {
                    if (rows.IsDBNull(1) || rows.GetString(1).StartsWith("CREATE VIRTUAL TABLE", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Unsupported table in the stopped mixed database.");
                    tables.Add((rows.GetString(0), rows.GetString(1)));
                }
            }
            foreach (var table in tables)
            {
                var columns = new List<(string Name, int KeyOrder)>();
                await using (var info = connection.CreateCommand())
                {
                    info.Transaction = transaction;
                    info.CommandText = $"PRAGMA table_info({Quote(table.Name)})";
                    await using var rows = await info.ExecuteReaderAsync(ct);
                    while (await rows.ReadAsync(ct)) columns.Add((rows.GetString(1), rows.GetInt32(5)));
                }
                if (columns.Count == 0) throw new InvalidDataException("A stopped mixed table has no columns.");
                string[] names = columns.Select(c => c.Name).Order(StringComparer.Ordinal).ToArray();
                string[] keys = columns.Where(c => c.KeyOrder > 0).OrderBy(c => c.KeyOrder).Select(c => c.Name).ToArray();
                if (keys.Length == 0) keys = names;
                Field(1, Encoding.UTF8.GetBytes(table.Name));
                Field(10, Encoding.UTF8.GetBytes(table.Schema));
                foreach (string name in names) Field(2, Encoding.UTF8.GetBytes(name));
                await using var command = connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = $"SELECT {string.Join(',', names.Select(Quote))} FROM {Quote(table.Name)} ORDER BY {string.Join(',', keys.Select(k => Quote(k) + " COLLATE BINARY"))}";
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    Field(3, []);
                    for (int i = 0; i < names.Length; i++)
                    {
                        if (reader.IsDBNull(i)) Field(4, []);
                        else if (reader.GetValue(i) is byte[] blob) Field(5, blob);
                        else if (reader.GetValue(i) is string value) Field(6, new UTF8Encoding(false, true).GetBytes(value));
                        else if (reader.GetValue(i) is long number)
                        {
                            byte[] encoded = new byte[8]; BinaryPrimitives.WriteInt64BigEndian(encoded, number); Field(7, encoded);
                        }
                        else if (reader.GetValue(i) is double real)
                        {
                            byte[] encoded = new byte[8]; BinaryPrimitives.WriteInt64BigEndian(encoded, BitConverter.DoubleToInt64Bits(real)); Field(9, encoded);
                        }
                        else throw new InvalidDataException("An unsupported logical mixed database field was encountered.");
                    }
                }
                Field(8, []);
            }
            return Convert.ToHexString(digest.GetHashAndReset());
        }
        foreach (var entity in modelDb.Model.GetEntityTypes().Where(e => e.GetTableName() is { } n
            && n.StartsWith("V8", StringComparison.Ordinal) && n != "V8LocalWriterAdmissions")
            .OrderBy(e => e.GetTableName(), StringComparer.Ordinal))
        {
            string table = entity.GetTableName()!;
            var store = StoreObjectIdentifier.Table(table, entity.GetSchema());
            string[] columns = entity.GetProperties().Select(p => p.GetColumnName(store)!).Distinct().Order(StringComparer.Ordinal).ToArray();
            string[] keys = entity.FindPrimaryKey()!.Properties.Select(p => p.GetColumnName(store)!).ToArray();
            Field(1, Encoding.UTF8.GetBytes(table));
            foreach (string column in columns) Field(2, Encoding.UTF8.GetBytes(column));
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = $"SELECT {string.Join(',', columns.Select(Quote))} FROM {Quote(table)} ORDER BY {string.Join(',', keys.Select(Quote))}";
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                Field(3, []);
                for (int i = 0; i < columns.Length; i++)
                {
                    if (reader.IsDBNull(i)) Field(4, []);
                    else if (reader.GetValue(i) is byte[] blob) Field(5, blob);
                    else if (reader.GetValue(i) is string value) Field(6, new UTF8Encoding(false, true).GetBytes(value));
                    else if (reader.GetValue(i) is long number)
                    {
                        byte[] encoded = new byte[8]; BinaryPrimitives.WriteInt64BigEndian(encoded, number); Field(7, encoded);
                    }
                    else throw new InvalidDataException("An unsupported logical V8 database field was encountered.");
                }
            }
            Field(8, []);
        }
        return Convert.ToHexString(digest.GetHashAndReset());
        void Field(byte tag, byte[] value)
        {
            total = checked(total + value.Length + 5);
            if (total > MaxDatabaseBytes) throw new InvalidDataException("The logical V8 database exceeds its digest budget.");
            Span<byte> header = stackalloc byte[5]; header[0] = tag;
            BinaryPrimitives.WriteInt32BigEndian(header[1..], value.Length);
            digest.AppendData(header); digest.AppendData(value);
        }
        static string Quote(string text) => "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
