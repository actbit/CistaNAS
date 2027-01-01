using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Nonempty standard SQLite/local claim transitions. A clean close
/// requires a newly captured independent DB/object/history pair and exact
/// source V7/legacy and V8 inventory equality. No physical deletion, credit, active recovery,
/// upgrade of unrelated roots, or ordinary-host activation here.</summary>
internal static partial class V8StandardLocalVerifiedLifecycle
{
    private sealed record ObjectDigest(string Key, long Bytes, string Sha256);
    private sealed record Cut(string Owners, string Digest, string Logical, ObjectDigest[] Inventory,
        V8QuiescedLocalPair.VolumeReport[] Reports, V8StandardLocalLegacySnapshot.Entry[] LegacyInventory);
    private const int MaxEntries = 1_000_000;

    internal static async Task CloseAsync(V8StandardLocalEmptyLifecycle.Claim claim,
        V8StandardLocalStorageLayout layout, LocalStorageProvider legacy, LocalStorageProvider objects,
        AppDbContext db, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied, string newIndependentPair,
        V8PairVerificationBudget budget, CancellationToken ct = default,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? priorBoundCuts = null)
    {
        await claim.Drain.StopAndDrainAsync(ct);
        string location = await V8StandardLocalEmptyLifecycle.RequireContextAsync(layout, legacy, objects, db, ct);
        var cuts = Freeze(supplied, claim.Active.DeploymentId);
        if (claim.Active.WriterId is null || V8SlotHistoryMaintenance.IsWriter(claim.Active.WriterId) || claim.Active.StorageIdentitySha256 != location)
            throw new InvalidDataException("Exact active local binding required.");
        string backup = RequireNewPair(layout, newIndependentPair);
        V8LocalWriterAdmissionRecord next;
        byte[] before = V8StandardLocalBindingGate.Encode(claim.Active);
        string? stagingRoot = null;
        try
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await RequireExactAsync(db, legacy, objects, before, ct);
            var verified = await VerifyAsync(layout, objects, cuts, budget, ct);
            if (claim.Active.VerifiedOwnerSetSha256 != verified.Owners
                && !(cuts.Length == 1 && V8StandardLocalEmptyLifecycle.IsEmptyBinding(claim.Active, location)))
            {
                // Only an independently verified signed extension of the exact
                // active prior owner set may change the closed owner digest.
                // Existing authority identities may never disappear or change.
                if (priorBoundCuts is null || OwnerSetDigest(priorBoundCuts, claim.Active.DeploymentId) != claim.Active.VerifiedOwnerSetSha256)
                    throw new InvalidDataException("The independent prior owner set differs.");
                var extensions = await ReadPinnedCutsAsync(db, claim.Active.DeploymentId, priorBoundCuts, ct);
                if (!extensions.SequenceEqual(cuts))
                    throw new InvalidDataException("The signed extension does not match the current verified cut.");
            }
            // A V8-only receipt is not a completed mixed backup. Keep the
            // entire candidate in a private same-parent staging directory until
            // the legacy objects, retained history, DB and source cut all match.
            // On interruption, no incomplete directory is visible at its final path.
            stagingRoot = CreateMixedStagingRoot(backup);
            string stagedPair = Path.Combine(stagingRoot, "pair");
            var copied = await V8QuiescedLocalPair.CopyManyAsync(layout.DatabasePath, layout.V8Root, stagedPair,
                cuts, ct, budget, includeRetainedDeltaHistory: true);
            if (!copied.SequenceEqual(verified.Reports))
                throw new InvalidDataException("Independent pair did not match the verified source.");
            // Preserve the complete separately located legacy object tree at
            // the same quiesced DB cut; never copy the live SQLite WAL as an
            // object or trust a V8-only pair as a mixed deployment backup.
            await V8StandardLocalLegacySnapshot.CopyAsync(layout, stagedPair, verified.LegacyInventory, budget, ct);
            string copyDb = Path.Combine(stagedPair, V8QuiescedLocalPair.DatabaseFile);
            string copyRoot = V8NormalReadAdmission.RequireDirectory(Path.Combine(stagedPair, V8QuiescedLocalPair.ObjectsDirectory));
            string historyRoot = V8NormalReadAdmission.RequireDirectory(Path.Combine(stagedPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
            var copyStorage = new LocalStorageProvider(copyRoot, true);
            var history = new LocalStorageProvider(historyRoot, true);
            await using (var restored = V8LocalWriterAdmission.OpenDatabase(copyDb, readOnly: true))
            {
                _ = await V8StoppedControlPlaneVerifier.VerifyAsync(restored, cuts, budget.PerVerificationTimeout, ct, requireSignedVolumeCreationProofs: true);
                _ = await V8RetainedDeltaHistorySupplement.VerifyAsync(restored, copyStorage, history, cuts, budget, ct);
            }
            if (verified.Logical != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(copyDb, ct))
                throw new InvalidDataException("The independent logical database differs.");
            var union = (await InventoryAsync(copyRoot, false, budget, ct))
                .Concat(await InventoryAsync(historyRoot, false, budget, ct)).OrderBy(x => x.Key, StringComparer.Ordinal).ToArray();
            if (union.Select(x => x.Key).Distinct(StringComparer.Ordinal).Count() != union.Length
                || !union.SequenceEqual(verified.Inventory))
                throw new InvalidDataException("The independent pair does not contain every exact retained source object.");
            // The transaction keeps the SQLite authority fenced through the
            // backup and final comparison. Never close after a changed source.
            var again = await VerifyAsync(layout, objects, cuts, budget, ct);
            if (again.Digest != verified.Digest) throw new InvalidDataException("The stopped source changed.");
            // Publish only the complete independently verified mixed pair.
            // A crash after this atomic rename but before the DB/marker close
            // may leave a complete pair and an active claim; it must not reopen
            // automatically. A crash earlier leaves only hidden staging.
            ct.ThrowIfCancellationRequested();
            _ = RequireNewPair(layout, backup);
            _ = V8NormalReadAdmission.RequireDirectory(stagedPair);
            Directory.Move(stagedPair, backup);
            next = Next(claim.Active, verified, writer: null);
            await ReplaceDbAsync(db, claim.Active, next, ct);
            await tx.CommitAsync(ct);
        }
        finally
        {
            // Do not delete any candidate contents on failure, nor any existing
            // backup. Remove only our now-empty staging wrapper when possible.
            if (stagingRoot is not null) TryRemoveEmptyMixedStagingRoot(stagingRoot);
        }
        await V8StandardLocalEmptyLifecycle.PublishAsync(legacy, objects, db, before, V8StandardLocalBindingGate.Encode(next), ct);
    }

    internal static async Task<V8StandardLocalEmptyLifecycle.Claim> AcquireClosedAsync(
        V8StandardLocalStorageLayout layout, LocalStorageProvider legacy, LocalStorageProvider objects,
        AppDbContext db, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied, bool allPreviousWritersStopped,
        V8PairVerificationBudget budget, CancellationToken ct = default, Action<long>? observeVerifiedBytes = null)
    {
        if (!allPreviousWritersStopped) throw new InvalidOperationException("Stopped previous writers are required.");
        string location = await V8StandardLocalEmptyLifecycle.RequireContextAsync(layout, legacy, objects, db, ct);
        if (await V8StandardLocalBindingGate.InspectAsync(layout, legacy, objects, db, ct)
            != V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification)
            throw new InvalidDataException("No exact closed V8 binding is available.");
        var closed = await V8StandardLocalEmptyLifecycle.Rows(db).SingleAsync(ct);
        byte[] before = V8StandardLocalBindingGate.Encode(closed);
        var cuts = Freeze(supplied, closed.DeploymentId);
        V8LocalWriterAdmissionRecord next;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            await RequireExactAsync(db, legacy, objects, before, ct);
            var checkedCut = await VerifyAsync(layout, objects, cuts, budget, ct);
            if (closed.StorageIdentitySha256 != location || closed.VerifiedOwnerSetSha256 != checkedCut.Owners
                || closed.VerifiedCutSha256 != checkedCut.Digest)
                throw new InvalidDataException("The exact closed signed authority cut no longer matches.");
            observeVerifiedBytes?.Invoke(checked(checkedCut.Inventory.Sum(i => i.Bytes) + checkedCut.LegacyInventory.Sum(i => i.Bytes)));
            next = Next(closed, checkedCut, Guid.NewGuid());
            await ReplaceDbAsync(db, closed, next, ct);
            await tx.CommitAsync(ct);
        }
        await V8StandardLocalEmptyLifecycle.PublishAsync(legacy, objects, db, before, V8StandardLocalBindingGate.Encode(next), ct);
        return new(next, new());
    }

    private static async Task RequireExactAsync(AppDbContext db, LocalStorageProvider legacy, LocalStorageProvider objects,
        byte[] exact, CancellationToken ct)
    {
        var row = await V8StandardLocalEmptyLifecycle.Rows(db).SingleOrDefaultAsync(ct);
        if (row is null || !exact.AsSpan().SequenceEqual(V8StandardLocalBindingGate.Encode(row))
            || !await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(legacy, objects, exact, ct)
            || await db.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync(ct)
            || await legacy.ExistsAsync(CanonicalStorageAdmission.Key, ct) || await objects.ExistsAsync(CanonicalStorageAdmission.Key, ct))
            throw new InvalidDataException("The exact standard claim is no longer present.");
    }

    private static V8LocalWriterAdmissionRecord Next(V8LocalWriterAdmissionRecord row, Cut cut, Guid? writer) => new()
    {
        DeploymentId = row.DeploymentId, StorageIdentitySha256 = row.StorageIdentitySha256,
        VerifiedOwnerSetSha256 = cut.Owners, VerifiedCutSha256 = cut.Digest, WriterId = writer, Revision = Guid.NewGuid(),
    };

    private static async Task ReplaceDbAsync(AppDbContext db, V8LocalWriterAdmissionRecord expected,
        V8LocalWriterAdmissionRecord next, CancellationToken ct)
    {
        if (await V8StandardLocalEmptyLifecycle.Rows(db).Where(r => r.Key == expected.Key && r.DeploymentId == expected.DeploymentId
            && r.StorageIdentitySha256 == expected.StorageIdentitySha256 && r.VerifiedOwnerSetSha256 == expected.VerifiedOwnerSetSha256
            && r.VerifiedCutSha256 == expected.VerifiedCutSha256 && r.WriterId == expected.WriterId && r.Revision == expected.Revision)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.WriterId, next.WriterId).SetProperty(r => r.Revision, next.Revision)
                .SetProperty(r => r.VerifiedOwnerSetSha256, next.VerifiedOwnerSetSha256).SetProperty(r => r.VerifiedCutSha256, next.VerifiedCutSha256), ct) != 1)
            throw new InvalidDataException("A concurrent database transition was refused.");
    }

    // The prior cuts come from an independently pinned, verified closed
    // binding, not from enrollment rows or an untrusted request. New authority
    // IDs are admitted only under a unique already pinned owner and a valid
    // signed creation proof. Catalog revisions are always read from the DB.
    internal static async Task<V8QuiescedLocalPair.VolumeCut[]> ReadPinnedCutsAsync(AppDbContext db, Guid deployment,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> prior, CancellationToken ct)
    {
        var pins = Freeze(prior, deployment);
        var actual = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (actual.Length > V8QuiescedLocalPair.MaxPairedVolumes || actual.Length < pins.Length)
            throw new InvalidDataException("The independent prior authority set is incomplete.");
        var derived = new List<V8QuiescedLocalPair.VolumeCut>(actual.Length);
        var bootstrap = new V8VolumeBootstrap(db);
        foreach (var row in actual)
        {
            var original = pins.SingleOrDefault(c => c.Expected.VolumeId == row.VolumeId);
            var ownerPins = pins.Where(c => c.IndependentlyPinnedOwner.UserId == row.OwnerId)
                .Select(c => c.IndependentlyPinnedOwner.Fingerprint).Distinct(StringComparer.Ordinal).ToArray();
            if (row.DeploymentId != deployment || row.VolumeId == Guid.Empty || row.KeyEpoch != 1
                || row.ProtocolVersion != 8 || row.IsRetired || row.CatalogRevision is not long revision
                || revision is < 0 or > V8PairedSnapshotVerifier.MaxReceipts || ownerPins.Length != 1
                || original is not null && original.IndependentlyPinnedOwner.UserId != row.OwnerId)
                throw new InvalidDataException("The authority is not part of the independent owner roster.");
            var pin = new V8SlotSignerPin(row.OwnerId, ownerPins[0]);
            if (original is not null && original.IndependentlyPinnedOwner != pin
                || !await bootstrap.VerifyCreationProofAsync(deployment, row.VolumeId, pin, ct))
                throw new InvalidDataException("The signed authority creation proof differs.");
            derived.Add(new(new(deployment, row.VolumeId, 1, revision), pin));
        }
        if (pins.Any(p => !derived.Any(c => c.Expected.VolumeId == p.Expected.VolumeId
            && c.IndependentlyPinnedOwner == p.IndependentlyPinnedOwner)))
            throw new InvalidDataException("A prior independently pinned volume is missing.");
        return Freeze(derived, deployment);
    }

    internal static string OwnerSetDigest(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied, Guid deployment)
    {
        var cuts = Freeze(supplied, deployment);
        return Digest(new { Format = "standard-local-v8-owners-v1", Pins = cuts.Select(c => new
        { c.Expected.DeploymentId, c.Expected.VolumeId, c.Expected.KeyEpoch, c.IndependentlyPinnedOwner }) });
    }

    internal sealed record ActiveOwnerContext(V8StandardLocalEmptyLifecycle.Claim Claim,
        V8StandardLocalStorageLayout Layout, LocalStorageProvider Legacy, LocalStorageProvider Objects,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> PriorCuts, int MaximumVolumes);

    internal static async Task<bool> ConfirmActiveOwnerClaimInTransactionAsync(ActiveOwnerContext context,
        AppDbContext db, V8SlotSignerPin pin, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null) throw new InvalidOperationException("Transaction required.");
        var active = context.Claim.Active;
        if (active.WriterId is null || V8SlotHistoryMaintenance.IsWriter(active.WriterId) || context.MaximumVolumes <= context.PriorCuts.Count
            || context.MaximumVolumes > V8QuiescedLocalPair.MaxPairedVolumes
            || OwnerSetDigest(context.PriorCuts, active.DeploymentId) != active.VerifiedOwnerSetSha256
            || !context.PriorCuts.Any(c => c.IndependentlyPinnedOwner == pin))
            return false;
        var row = await V8StandardLocalEmptyLifecycle.Rows(db).SingleOrDefaultAsync(ct);
        byte[] exact = V8StandardLocalBindingGate.Encode(active);
        if (row is null || !exact.AsSpan().SequenceEqual(V8StandardLocalBindingGate.Encode(row))
            || !await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(context.Legacy, context.Objects, exact, ct))
            return false;
        // The claim row is checked under the SQLite write transaction. The
        // complete prior/extended set must still be valid before any insert.
        _ = await ReadPinnedCutsAsync(db, active.DeploymentId, context.PriorCuts, ct);
        return await db.Users.AsNoTracking().AnyAsync(u => u.Id == pin.UserId, ct);
    }

    private static V8QuiescedLocalPair.VolumeCut[] Freeze(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied, Guid deployment)
    {
        var cuts = V8QuiescedLocalPair.FreezeCuts(supplied).OrderBy(c => c.Expected.VolumeId).ToArray();
        if (deployment == Guid.Empty || cuts.Any(c => c.Expected.DeploymentId != deployment || c.Expected.VolumeId == Guid.Empty
            || c.Expected.KeyEpoch != 1 || c.Expected.CatalogRevision is < 0 or > V8PairedSnapshotVerifier.MaxReceipts
            || c.IndependentlyPinnedOwner.UserId.Length is < 1 or > 256 || c.IndependentlyPinnedOwner.Fingerprint is not { Length: 64 }
            || c.IndependentlyPinnedOwner.Fingerprint.Any(x => x is not (>= 'A' and <= 'F') and not (>= '0' and <= '9'))))
            throw new InvalidDataException("Exact supported independent owner set required.");
        return cuts;
    }

    private static Task<Cut> VerifyAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider storage,
        V8QuiescedLocalPair.VolumeCut[] cuts, V8PairVerificationBudget budget, CancellationToken ct)
        => VerifyDatabaseAsync(layout, storage, layout.DatabasePath, cuts, budget, ct);

    // Ordinary verification always reads the live DB path. Only the explicit
    // stopped schema transition may verify a staged migrated candidate instead.
    private static async Task<Cut> VerifyDatabaseAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider storage,
        string database, V8QuiescedLocalPair.VolumeCut[] cuts, V8PairVerificationBudget budget, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        string objectRoot = layout.V8Root;
        string logical = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(database, stop);
        await using var db = V8LocalWriterAdmission.OpenDatabase(database, readOnly: true);
        if (!(await db.Database.GetAppliedMigrationsAsync(stop)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("Current SQLite schema required.");
        // Any unrecognized V8 table is an unsupported logical authority,
        // rather than evidence that existing rows were fully verified.
        var expectedTables = db.Model.GetEntityTypes().Select(e => e.GetTableName()).OfType<string>()
            .Where(n => n.StartsWith("V8", StringComparison.Ordinal)).ToHashSet(StringComparer.Ordinal);
        await db.Database.OpenConnectionAsync(stop);
        try
        {
            await using var query = db.Database.GetDbConnection().CreateCommand();
            query.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'V8%'";
            var tables = new HashSet<string>(StringComparer.Ordinal);
            await using var reader = await query.ExecuteReaderAsync(stop);
            while (await reader.ReadAsync(stop)) tables.Add(reader.GetString(0));
            if (!expectedTables.SetEquals(tables)) throw new InvalidDataException("Unknown or missing V8 authority tables.");
        }
        finally { await db.Database.CloseConnectionAsync(); }
        var scopes = await db.V8VolumeAuthorities.AsNoTracking().Take(V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(stop);
        if (scopes.Length != cuts.Length || cuts.Any(c => !scopes.Any(v => v.DeploymentId == c.Expected.DeploymentId
            && v.VolumeId == c.Expected.VolumeId && v.KeyEpoch == c.Expected.KeyEpoch && v.CatalogRevision == c.Expected.CatalogRevision
            && v.OwnerId == c.IndependentlyPinnedOwner.UserId && !v.IsRetired && v.ProtocolVersion == 8)))
            throw new InvalidDataException("The full signed authority set differs.");
        _ = await V8StoppedControlPlaneVerifier.VerifyAsync(db, cuts, budget.PerVerificationTimeout, stop, requireSignedVolumeCreationProofs: true);
        var reports = new List<V8QuiescedLocalPair.VolumeReport>();
        long bytes = 0;
        foreach (var cut in cuts)
        {
            var r = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage, cut.Expected, cut.IndependentlyPinnedOwner, stop, budget);
            bytes = checked(bytes + r.CiphertextBytes);
            if (bytes > budget.MaxCiphertextBytes || r.ReferencedCiphertextSetSha256 is not { Length: 64 })
                throw new InvalidDataException("The verified reference set exceeds its budget.");
            reports.Add(new(cut.Expected, r));
        }
        var inventory = await InventoryAsync(objectRoot, true, budget, stop);
        var legacyInventory = await V8StandardLocalLegacySnapshot.InventoryAsync(layout, budget, stop);
        if (checked(inventory.Sum(e => e.Bytes) + legacyInventory.Sum(e => e.Bytes)) > budget.MaxCiphertextBytes)
            throw new InvalidDataException("The exact mixed source inventory exceeds its verification budget.");
        if (logical != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(database, stop))
            throw new InvalidDataException("The logical stopped database changed.");
        string owners = OwnerSetDigest(cuts, cuts[0].Expected.DeploymentId);
        string digest = CutDigest(owners, logical, inventory, legacyInventory, reports);
        return new(owners, digest, logical, inventory, reports.ToArray(), legacyInventory);
    }

    private static string CutDigest(string owners, string logical, ObjectDigest[] inventory,
        V8StandardLocalLegacySnapshot.Entry[] legacyInventory, IEnumerable<V8QuiescedLocalPair.VolumeReport> reports)
        => Digest(new { Format = "standard-local-mixed-cut-v2", Owners = owners, Logical = logical, Inventory = inventory, LegacyInventory = legacyInventory,
            Volumes = reports.Select(r => new { r.Expected, r.Report.CatalogRevision, r.Report.Files, r.Report.CompletedReceipts,
                r.Report.Objects, r.Report.CiphertextBytes, r.Report.ReferencedCiphertextSetSha256 }) });

    private static string Digest<T>(T data) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(data)));

    private static async Task<ObjectDigest[]> InventoryAsync(string root, bool live, V8PairVerificationBudget budget,
        CancellationToken ct)
    {
        root = V8NormalReadAdmission.RequireDirectory(root);
        var pending = new Stack<string>(); pending.Push(root);
        var files = new List<ObjectDigest>();
        int count = 0; long total = 0;
        while (pending.TryPop(out string? directory))
        foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
        {
            ct.ThrowIfCancellationRequested();
            if (++count > MaxEntries) throw new InvalidDataException("Object inventory exceeds the entry bound.");
            V8NormalReadAdmission.RejectLink(entry);
            if (Directory.Exists(entry)) { pending.Push(entry); continue; }
            string key = Path.GetRelativePath(root, entry).Replace(Path.DirectorySeparatorChar, '/');
            if (live && (key == V8WriterStorageAdmission.Key || key == V8WriterStorageAdmission.Key + ".lock")) continue;
            await using var stream = new FileStream(entry, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            long length = stream.Length;
            total = checked(total + length);
            if (total > budget.MaxCiphertextBytes) throw new InvalidDataException("Full retained object inventory exceeds the byte bound.");
            string sha = Convert.ToHexString(await SHA256.HashDataAsync(stream, ct));
            if (length != stream.Length || stream.Position != length) throw new InvalidDataException("Object changed during verification.");
            files.Add(new(key, length, sha));
        }
        return files.OrderBy(x => x.Key, StringComparer.Ordinal).ToArray();
    }

    private static string CreateMixedStagingRoot(string backup)
    {
        string parent = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(backup)!);
        string stage = Path.Combine(parent, ".v8-standard-pair-tmp-" + Guid.NewGuid().ToString("N"));
        V8NormalReadAdmission.RejectLink(stage);
        if (File.Exists(stage) || Directory.Exists(stage))
            throw new InvalidDataException("A new mixed pair staging directory is required.");
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(stage);
        else Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return V8NormalReadAdmission.RequireDirectory(stage);
    }

    private static void TryRemoveEmptyMixedStagingRoot(string stage)
    {
        try
        {
            V8NormalReadAdmission.RejectLink(stage);
            if (Directory.Exists(stage) && !Directory.EnumerateFileSystemEntries(stage).Any())
                Directory.Delete(stage, recursive: false);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (InvalidDataException) { }
    }

    private static string RequireNewPair(V8StandardLocalStorageLayout layout, string path)
    {
        if (!Path.IsPathFullyQualified(path)) throw new InvalidDataException("An absolute independent pair location is required.");
        string pair = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        _ = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(pair)
            ?? throw new InvalidDataException("Independent pair parent is required."));
        V8NormalReadAdmission.RejectLink(pair);
        if (File.Exists(pair) || Directory.Exists(pair) || new[] { layout.LegacyRoot, layout.V8Root, layout.DatabasePath }
            .Any(p => V8NormalReadAdmission.Within(pair, p) || V8NormalReadAdmission.Within(p, pair)))
            throw new InvalidDataException("An absent independent location disjoint from the live stores is required.");
        return pair;
    }
}
