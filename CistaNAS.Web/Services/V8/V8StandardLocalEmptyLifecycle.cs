using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Durable lifecycle for a confirmed new, empty standard local deployment.
/// Not an upgrade/recovery or a grant to publish files: the signed owner/control
/// plane and nonempty verified-cut lifecycle must be wired separately.
/// Every incomplete transition stays blocked in both old and new startup paths.
/// </summary>
internal static class V8StandardLocalEmptyLifecycle
{
    private static string Digest(params string[] value) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value)));
    private static readonly string EmptyOwners = Digest("CistaNAS/v8/standard-local/empty-owners/v1");
    private static string EmptyCut(Guid deployment, string location) =>
        Digest("CistaNAS/v8/standard-local/empty-cut/v1", deployment.ToString("N"), location, EmptyOwners);

    internal sealed record Claim(V8LocalWriterAdmissionRecord Active, V8SequentialWriterDrain Drain);

    // Fresh-location authority is provided by the initial provisioning path,
    // not inferred from a missing marker or failed lookup. Existing V7 stores
    // require a separate verified stopped upgrade; no format migration here.
    internal static async Task<Claim> CreateFreshAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, bool confirmedNewLocationsAndAllWritersStopped, CancellationToken ct = default)
    {
        if (!confirmedNewLocationsAndAllWritersStopped)
            throw new InvalidOperationException("Confirmed new locations and stopped writers are required.");
        string location = await RequireContextAsync(layout, legacy, objects, db, ct);
        if (await V8StandardLocalBindingGate.InspectAsync(layout, legacy, objects, db, ct)
            != V8StandardLocalBindingGate.Observation.UnboundRequiresFreshProof)
            throw new InvalidDataException("A bound deployment cannot be initialized again.");
        RequireFreshLegacy(layout);
        Guid deployment = Guid.NewGuid();
        var active = new V8LocalWriterAdmissionRecord
        {
            DeploymentId = deployment, StorageIdentitySha256 = location,
            VerifiedOwnerSetSha256 = EmptyOwners, VerifiedCutSha256 = EmptyCut(deployment, location),
            WriterId = Guid.NewGuid(), Revision = Guid.NewGuid(),
        };
        byte[] desired = V8StandardLocalBindingGate.Encode(active);
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            await RequireEmptyAsync(layout, legacy, objects, db, bound: false, ct);
            if (await Rows(db).AnyAsync(ct) || await V8WriterStorageAdmission.ReadAsync(legacy, ct) is not null
                || await V8WriterStorageAdmission.ReadAsync(objects, ct) is not null)
                throw new InvalidDataException("An existing or incomplete standard binding prevents initialization.");
            RequireFreshLegacy(layout);
            db.Set<V8LocalWriterAdmissionRecord>().Add(active);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
        }
        db.Entry(active).State = EntityState.Detached;
        await PublishAsync(legacy, objects, db, null, desired, ct);
        return new(active, new());
    }

    internal static async Task<Claim> AcquireEmptyClosedAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, bool allPreviousWritersStopped, CancellationToken ct = default)
    {
        if (!allPreviousWritersStopped) throw new InvalidOperationException("Stopped writers are required.");
        string location = await RequireContextAsync(layout, legacy, objects, db, ct);
        if (await V8StandardLocalBindingGate.InspectAsync(layout, legacy, objects, db, ct)
            != V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification)
            throw new InvalidDataException("No existing closed standard binding.");
        var closed = await Rows(db).SingleAsync(ct);
        RequireEmptyBinding(closed, location);
        var active = Next(closed, Guid.NewGuid());
        await TransitionAsync(layout, legacy, objects, db, closed, active, ct);
        return new(active, new());
    }

    internal static async Task CloseEmptyAsync(Claim claim, V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, CancellationToken ct = default)
    {
        await claim.Drain.StopAndDrainAsync(ct);
        string location = await RequireContextAsync(layout, legacy, objects, db, ct);
        RequireEmptyBinding(claim.Active, location);
        if (claim.Active.WriterId is null || V8SlotHistoryMaintenance.IsWriter(claim.Active.WriterId)) throw new InvalidDataException("An active claim is required.");
        await TransitionAsync(layout, legacy, objects, db, claim.Active, Next(claim.Active, null), ct);
    }

    // Only a live, exact empty claim may commission the first signed owner.
    // The pin is supplied independently by the trusted provisioning path, not
    // obtained from an enrollment row or claimed by an unauthenticated client.
    internal sealed record FirstOwnerContext(Claim Claim, V8StandardLocalStorageLayout Layout,
        LocalStorageProvider Legacy, LocalStorageProvider Objects);

    internal static async Task<bool> CheckFirstOwnerContextAsync(FirstOwnerContext context, AppDbContext db,
        CancellationToken ct)
    {
        string location = await RequireContextAsync(context.Layout, context.Legacy, context.Objects, db, ct);
        RequireEmptyBinding(context.Claim.Active, location);
        return context.Claim.Active.WriterId is not null && !V8SlotHistoryMaintenance.IsWriter(context.Claim.Active.WriterId);
    }

    internal static async Task<bool> ConfirmFirstOwnerClaimInTransactionAsync(FirstOwnerContext context,
        AppDbContext db, string ownerId, CancellationToken ct, bool allowUnenrolled = false)
    {
        // Reconcile the durable claim inside the same SQLite transaction as
        // publication, under the live drain lease held by the caller.
        if (db.Database.CurrentTransaction is null) throw new InvalidOperationException("Transaction required.");
        var expected = context.Claim.Active;
        var row = await Rows(db).SingleOrDefaultAsync(ct);
        if (row is null || expected.WriterId is null || V8SlotHistoryMaintenance.IsWriter(expected.WriterId)) return false;
        byte[] exact = V8StandardLocalBindingGate.Encode(expected);
        if (!exact.AsSpan().SequenceEqual(V8StandardLocalBindingGate.Encode(row))
            || !await MarkersMatchAsync(context.Legacy, context.Objects, exact, ct))
            return false;
        await RequireEmptyAsync(context.Layout, context.Legacy, context.Objects, db, bound: true, ct,
            firstOwnerControlPlane: true);
        var identities = await db.V8SigningIdentities.AsNoTracking().Select(i => new { i.DeploymentId, i.UserId }).Take(2).ToArrayAsync(ct);
        return (allowUnenrolled && identities.Length == 0)
            || (identities.Length == 1 && identities[0].DeploymentId == expected.DeploymentId && identities[0].UserId == ownerId);
    }

    internal static IQueryable<V8LocalWriterAdmissionRecord> Rows(AppDbContext db) =>
        db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking();

    private static V8LocalWriterAdmissionRecord Next(V8LocalWriterAdmissionRecord old, Guid? writer) => new()
    {
        DeploymentId = old.DeploymentId, StorageIdentitySha256 = old.StorageIdentitySha256,
        VerifiedOwnerSetSha256 = old.VerifiedOwnerSetSha256, VerifiedCutSha256 = old.VerifiedCutSha256,
        WriterId = writer, Revision = Guid.NewGuid(),
    };

    private static void RequireEmptyBinding(V8LocalWriterAdmissionRecord row, string location)
    {
        if (!IsEmptyBinding(row, location))
            throw new InvalidDataException("A nonempty or foreign binding requires signed cut verification.");
    }

    internal static bool IsEmptyBinding(V8LocalWriterAdmissionRecord row, string location)
        => row.StorageIdentitySha256 == location && row.VerifiedOwnerSetSha256 == EmptyOwners
            && row.VerifiedCutSha256 == EmptyCut(row.DeploymentId, location);

    internal static async Task<string> RequireContextAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, CancellationToken ct)
    {
        string location = V8StandardLocalBindingGate.LocationDigest(layout, legacy, objects, db);
        if (!V8WriterStorageAdmission.IsSupported(legacy) || !V8WriterStorageAdmission.IsSupported(objects)
            || System.Transactions.Transaction.Current is not null
            || !(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("Current standalone SQLite schema and immutable local providers are required.");
        return location;
    }

    private static async Task TransitionAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, V8LocalWriterAdmissionRecord expected, V8LocalWriterAdmissionRecord next,
        CancellationToken ct)
    {
        byte[] previous = V8StandardLocalBindingGate.Encode(expected), desired = V8StandardLocalBindingGate.Encode(next);
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            await RequireEmptyAsync(layout, legacy, objects, db, bound: true, ct);
            if (!await MarkersMatchAsync(legacy, objects, previous, ct))
                throw new InvalidDataException("The exact previous storage binding is missing.");
            if (await Rows(db).Where(r => r.Key == expected.Key && r.DeploymentId == expected.DeploymentId
                && r.StorageIdentitySha256 == expected.StorageIdentitySha256 && r.VerifiedOwnerSetSha256 == expected.VerifiedOwnerSetSha256
                && r.VerifiedCutSha256 == expected.VerifiedCutSha256 && r.WriterId == expected.WriterId && r.Revision == expected.Revision)
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.WriterId, next.WriterId).SetProperty(r => r.Revision, next.Revision), ct) != 1)
                throw new InvalidDataException("The exact previous database binding is missing.");
            await tx.CommitAsync(ct);
        }
        // Never undo a committed DB transition when an I/O response is uncertain.
        await PublishAsync(legacy, objects, db, previous, desired, ct);
    }

    internal static async Task PublishAsync(LocalStorageProvider legacy, LocalStorageProvider objects, AppDbContext db,
        byte[]? previous, byte[] desired, CancellationToken ct)
    {
        if (!await V8WriterStorageAdmission.CompareExchangeAsync(legacy, previous, desired, ct)
            || !await V8WriterStorageAdmission.CompareExchangeAsync(objects, previous, desired, ct)
            || !await MarkersMatchAsync(legacy, objects, desired, ct))
            throw new InvalidDataException("Incomplete standard binding remains blocked; stopped recovery is required.");
        byte[] exact = V8StandardLocalBindingGate.Encode(await Rows(db).SingleAsync(ct));
        if (!desired.AsSpan().SequenceEqual(exact))
            throw new InvalidDataException("Incomplete standard binding remains blocked; stopped recovery is required.");
    }

    internal static async Task<bool> MarkersMatchAsync(LocalStorageProvider legacy, LocalStorageProvider objects,
        byte[] expected, CancellationToken ct) =>
        (await V8WriterStorageAdmission.ReadAsync(legacy, ct)) is { } a && a.AsSpan().SequenceEqual(expected)
        && (await V8WriterStorageAdmission.ReadAsync(objects, ct)) is { } b && b.AsSpan().SequenceEqual(expected);

    private static async Task RequireEmptyAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider objects, AppDbContext db, bool bound, CancellationToken ct, bool firstOwnerControlPlane = false)
    {
        if (await db.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync(ct)
            || await legacy.ExistsAsync(CanonicalStorageAdmission.Key, ct) || await objects.ExistsAsync(CanonicalStorageAdmission.Key, ct))
            throw new InvalidDataException("Existing canonical authority requires separate verified upgrade.");
        // Check every mapped V8 table, including child ordinals/drafts and
        // vault/enrollment state. A missing table or failed query is refusal.
        var current = db.Database.CurrentTransaction ?? throw new InvalidOperationException("Transaction required.");
        var tables = db.Model.GetEntityTypes().Select(e => e.GetTableName()).OfType<string>()
            .Where(n => n.StartsWith("V8", StringComparison.Ordinal) && n != "V8LocalWriterAdmissions")
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        // Unknown V8 tables also prevent automatic initialization; a newer
        // or incomplete schema cannot be treated as an empty known schema.
        var actualTables = new HashSet<string>(StringComparer.Ordinal);
        await using (var schema = db.Database.GetDbConnection().CreateCommand())
        {
            schema.Transaction = current.GetDbTransaction();
            schema.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'V8%'";
            await using var reader = await schema.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct)) actualTables.Add(reader.GetString(0));
        }
        if (!actualTables.SetEquals(tables.Append("V8LocalWriterAdmissions")))
            throw new InvalidDataException("Unknown or missing V8 authority tables require stopped verification.");
        foreach (string table in tables)
        {
            if (firstOwnerControlPlane && (table is "V8SigningIdentities" or "V8VolumeAuthorities" or "V8OwnerVolumeCreationProofs")) continue;
            await using var command = db.Database.GetDbConnection().CreateCommand();
            command.Transaction = current.GetDbTransaction();
            command.CommandText = "SELECT EXISTS(SELECT 1 FROM \"" + table.Replace("\"", "\"\"", StringComparison.Ordinal) + "\")";
            if (Convert.ToInt64(await command.ExecuteScalarAsync(ct)) != 0)
                throw new InvalidDataException("Existing V8 state requires signed cut verification.");
        }
        V8NormalReadAdmission.RequireDirectory(layout.V8Root);
        foreach (string entry in Directory.EnumerateFileSystemEntries(layout.V8Root))
        {
            ct.ThrowIfCancellationRequested();
            V8NormalReadAdmission.RejectLink(entry);
            string name = Path.GetFileName(entry);
            if (!bound || !File.Exists(entry) || name != V8WriterStorageAdmission.Key && name != V8WriterStorageAdmission.Key + ".lock")
                throw new InvalidDataException("The V8 object root is not demonstrably empty.");
        }
    }

    private static void RequireFreshLegacy(V8StandardLocalStorageLayout layout)
    {
        V8NormalReadAdmission.RequireDirectory(layout.LegacyRoot);
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        string[] allowed = [layout.DatabasePath, layout.DatabasePath + "-wal", layout.DatabasePath + "-shm", layout.DatabasePath + "-journal"];
        foreach (string entry in Directory.EnumerateFileSystemEntries(layout.LegacyRoot))
        {
            V8NormalReadAdmission.RejectLink(entry);
            if (!File.Exists(entry) || !allowed.Contains(entry, comparer))
                throw new InvalidDataException("Existing legacy files require verified stopped upgrade, never fresh initialization.");
        }
    }
}
