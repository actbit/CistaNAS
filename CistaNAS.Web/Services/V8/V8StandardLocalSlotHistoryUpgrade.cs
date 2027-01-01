using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace CistaNAS.Web.Services.V8;

// Explicit same-location, stopped, single-version additive migration. Normal
// admission never accepts a projected digest or any copied claim. The only
// mutation of a source requires the verified old closed binding to first
// transition to a private maintenance-active claim; no writer is returned.
internal static partial class V8StandardLocalVerifiedLifecycle
{
    private const string SlotHistoryPrior = "20261228220800_V8ExpandedInitialOverlayCandidates";
    private const string SlotHistoryNext = "20270102031000_V8ReceiverSlotPolicyHistory";
    private const long MaxUpgradeDatabaseBytes = 256L * 1024 * 1024;

    private sealed record LocalSlotHistoryIntent(string Format,string RetainedPair,string Location,string OldLogical,string Logical,
        V8LocalWriterAdmissionRecord From,V8LocalWriterAdmissionRecord Maintenance,V8LocalWriterAdmissionRecord Desired,
        V8QuiescedLocalPair.VolumeCut[] Cuts,string FromMigration,string ToMigration);

    internal static async Task UpgradeSlotHistoryClosedAsync(V8StandardLocalStorageLayout layout,
        LocalStorageProvider legacy, LocalStorageProvider objects, AppDbContext db,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied, string retainedPair, string backupRoot,
        bool allPreviousWritersStopped, V8PairVerificationBudget budget, CancellationToken ct, string? resumeIntentPath=null, Action<V8SlotHistoryTransitionPoint>? observeTransition=null)
    {
        if (!allPreviousWritersStopped || !db.Database.IsSqlite() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null
            || !V8WriterStorageAdmission.IsSupported(legacy) || !V8WriterStorageAdmission.IsSupported(objects))
            throw new InvalidDataException("A separately confirmed stopped standalone SQLite source is required.");
        string location = V8StandardLocalBindingGate.LocationDigest(layout, legacy, objects, db);
        bool resuming=resumeIntentPath is not null;
        bool sourceBefore=!(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations());
        await RequireExactSlotMigrationSchemaAsync(db,sourceBefore,ct);
        if(!resuming&&!sourceBefore)throw new InvalidDataException("The initial migration requires the exact prior schema.");
        if(!resuming && await V8StandardLocalBindingGate.InspectAsync(layout,legacy,objects,db,ct)
            !=V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification)
            throw new InvalidDataException("An existing exact closed StandardLocal binding is required.");

        if (!Path.IsPathFullyQualified(retainedPair) || !Path.IsPathFullyQualified(backupRoot))
            throw new InvalidDataException("Absolute retained pair and backup paths required.");
        retainedPair = V8NormalReadAdmission.RequireDirectory(retainedPair);
        backupRoot = V8NormalReadAdmission.RequireDirectory(backupRoot);
        if (new[] { layout.DatabasePath, layout.V8Root, layout.LegacyRoot }.Any(l =>
            V8NormalReadAdmission.Within(l, retainedPair) || V8NormalReadAdmission.Within(retainedPair, l)
            || V8NormalReadAdmission.Within(l, backupRoot) || V8NormalReadAdmission.Within(backupRoot, l))
            || V8NormalReadAdmission.Within(backupRoot, retainedPair))
            throw new InvalidDataException("The independent cut and work parent must be disjoint from all live locations.");
        LocalSlotHistoryIntent? existing=null;
        if(resuming)
        {
            if(!Path.IsPathFullyQualified(resumeIntentPath!) || !V8NormalReadAdmission.Within(resumeIntentPath!,backupRoot)
                || V8NormalReadAdmission.Within(resumeIntentPath!,retainedPair))
                throw new InvalidDataException("The exact durable intent must be inside the independent work parent, outside the retained pair.");
            existing=await V8SlotHistoryMaintenance.ReadIntentAsync<LocalSlotHistoryIntent>(resumeIntentPath!,ct);
            if(existing.From is null||existing.Maintenance is null||existing.Desired is null||existing.Cuts is null)
                throw new InvalidDataException("Incomplete durable upgrade intent.");
        }
        var old=existing?.From??await V8StandardLocalEmptyLifecycle.Rows(db).SingleAsync(ct);
        byte[] oldMarker=V8StandardLocalBindingGate.Encode(old);
        if(old.Key!=V8LocalWriterAdmissionRecord.PrimaryKey||old.WriterId is not null||old.StorageIdentitySha256!=location
            || V8StandardLocalEmptyLifecycle.IsEmptyBinding(old,location))
            throw new InvalidDataException("Only the exact prior nonempty closed physical source may be upgraded.");
        var cuts=Freeze(supplied,old.DeploymentId);
        string archivedDb = Path.Combine(retainedPair, V8QuiescedLocalPair.DatabaseFile);
        string archivedObjects = V8NormalReadAdmission.RequireDirectory(Path.Combine(retainedPair, V8QuiescedLocalPair.ObjectsDirectory));
        string archivedHistory = V8NormalReadAdmission.RequireDirectory(Path.Combine(retainedPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
        string archivedLegacy = V8NormalReadAdmission.RequireDirectory(Path.Combine(retainedPair, V8StandardLocalLegacySnapshot.ObjectsDirectory));
        V8NormalReadAdmission.RejectLink(archivedDb);
        if (!File.Exists(archivedDb)) throw new InvalidDataException("The retained database is missing.");
        var archiveLayout = new V8StandardLocalStorageLayout(archivedLegacy, archivedObjects, archivedDb);
        var archiveObjects = new LocalStorageProvider(archivedObjects, true);
        var archiveHistory = new LocalStorageProvider(archivedHistory, true);
        var archiveLegacy = new LocalStorageProvider(archivedLegacy, true);
        foreach (var provider in new[] { archiveObjects, archiveHistory, archiveLegacy })
            if (await V8WriterStorageAdmission.ReadAsync(provider, ct) is not null
                || await provider.ExistsAsync(CanonicalStorageAdmission.Key, ct))
                throw new InvalidDataException("The retained pair must not carry any live writer marker.");
        string oldLogical = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(archivedDb, ct);
        await using (var priorDb = V8LocalWriterAdmission.OpenDatabase(archivedDb, readOnly: true))
            await RequireExactSlotMigrationSchemaAsync(priorDb, before: true, ct);
        if (sourceBefore && oldLogical != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct))
            throw new InvalidDataException("The retained prior database is not the exact stopped cut.");

        // Keep a bounded durable independently inspectable work directory and
        // the original retained old pair. Never modify either old archive or
        // any user storage objects; never delete a failed candidate.
        string work = RequireNewPair(layout, Path.Combine(backupRoot, "slot-history-upgrade-" + Guid.NewGuid().ToString("N")));
        if (V8NormalReadAdmission.Within(work, retainedPair) || V8NormalReadAdmission.Within(retainedPair, work))
            throw new InvalidDataException("The upgrade work path overlaps the retained pair.");
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(work);
        else Directory.CreateDirectory(work, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        work = V8NormalReadAdmission.RequireDirectory(work);
        string candidateDb = Path.Combine(work, "candidate.sqlite"), projectionDb = Path.Combine(work, "projection.sqlite");
        await SnapshotUpgradeDatabaseAsync(archivedDb, candidateDb, ct);
        await using (var candidate = V8LocalWriterAdmission.OpenDatabase(candidateDb, readOnly: false))
        {
            await RequireExactSlotMigrationSchemaAsync(candidate, before: true, ct);
            await candidate.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryNext, ct);
            await RequireExactSlotMigrationSchemaAsync(candidate, before: false, ct);
            if (await candidate.Set<V8SlotPolicyHistoryRecord>().AnyAsync(ct)
                || await candidate.Set<V8SlotVolume>().AnyAsync(v => v.PolicyGeneration != null, ct))
                throw new InvalidDataException("The additive migration must not bind historical grants.");
        }
        await SnapshotUpgradeDatabaseAsync(candidateDb, projectionDb, ct);
        await using (var projection = V8LocalWriterAdmission.OpenDatabase(projectionDb, readOnly: false))
        {
            await projection.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryPrior, ct);
            await RequireExactSlotMigrationSchemaAsync(projection, before: true, ct);
        }
        if (oldLogical != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(projectionDb, ct))
            throw new InvalidDataException("The separate, guarded old-schema projection differs from the exact prior database.");

        var verified = await VerifyDatabaseAsync(layout, objects, candidateDb, cuts, budget, ct);
        if (old.VerifiedOwnerSetSha256 != verified.Owners || old.VerifiedCutSha256
            != CutDigest(verified.Owners, oldLogical, verified.Inventory, verified.LegacyInventory, verified.Reports))
            throw new InvalidDataException("The independently reconstructed exact old signed cut does not match the closed binding.");
        await using (var restored = V8LocalWriterAdmission.OpenDatabase(candidateDb, readOnly: true))
        {
            _ = await V8StoppedControlPlaneVerifier.VerifyAsync(restored, cuts, budget.PerVerificationTimeout, ct, requireSignedVolumeCreationProofs: true);
            _ = await V8RetainedDeltaHistorySupplement.VerifyAsync(restored, archiveObjects, archiveHistory, cuts, budget, ct);
        }
        async Task RequireRetainedAndLiveUnchangedAsync(bool before, CancellationToken token)
        {
            var oldObjects = (await InventoryAsync(archivedObjects, false, budget, token))
                .Concat(await InventoryAsync(archivedHistory, false, budget, token)).OrderBy(x => x.Key, StringComparer.Ordinal).ToArray();
            var liveObjects = await InventoryAsync(layout.V8Root, true, budget, token);
            var oldLegacy = await V8StandardLocalLegacySnapshot.InventoryAsync(archiveLayout, budget, token);
            var liveLegacy = await V8StandardLocalLegacySnapshot.InventoryAsync(layout, budget, token);
            if (oldObjects.Select(x => x.Key).Distinct(StringComparer.Ordinal).Count() != oldObjects.Length
                || !oldObjects.SequenceEqual(verified.Inventory)
                || !verified.Inventory.SequenceEqual(liveObjects)
                || !verified.LegacyInventory.SequenceEqual(oldLegacy)
                || !verified.LegacyInventory.SequenceEqual(liveLegacy)
                || oldLogical != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(archivedDb, token)
                || (before ? oldLogical : verified.Logical) != await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, token))
                throw new InvalidDataException("The exact old archive or stopped live inventory changed.");
        }
        await RequireRetainedAndLiveUnchangedAsync(sourceBefore, ct);

        // The prior cut and new cut are independently reconstructed above.
        // Bind the maintenance claim to both digests and exact revisions, not
        // merely to an operator-supplied active WriterId.
        var desired=new V8LocalWriterAdmissionRecord {DeploymentId=old.DeploymentId,StorageIdentitySha256=location,
            VerifiedOwnerSetSha256=verified.Owners,VerifiedCutSha256=verified.Digest,WriterId=null,
            Revision=existing?.Desired.Revision??Guid.NewGuid()};
        Guid writer=existing?.Maintenance.WriterId??V8SlotHistoryMaintenance.NewWriterId(),revision=existing?.Maintenance.Revision??Guid.NewGuid();
        if(!V8SlotHistoryMaintenance.IsWriter(writer)||revision==Guid.Empty||desired.Revision==Guid.Empty
            || new[]{old.Revision,revision,desired.Revision}.Distinct().Count()!=3)
            throw new InvalidDataException("Invalid exact maintenance identity.");
        var maintenance=new V8LocalWriterAdmissionRecord {DeploymentId=old.DeploymentId,StorageIdentitySha256=location,
            VerifiedOwnerSetSha256=old.VerifiedOwnerSetSha256,WriterId=writer,Revision=revision,
            VerifiedCutSha256=V8SlotHistoryMaintenance.Digest("sqlite",new {location,old,desired,writer,revision,oldLogical,verified.Logical})};
        byte[] maintenanceMarker=V8StandardLocalBindingGate.Encode(maintenance),desiredMarker=V8StandardLocalBindingGate.Encode(desired);
        var expected=new LocalSlotHistoryIntent("standard-slot-history-upgrade-v2",retainedPair,location,oldLogical,verified.Logical,
            old,maintenance,desired,cuts,SlotHistoryPrior,SlotHistoryNext);
        if(existing is not null && (existing.Format!=expected.Format||existing.RetainedPair!=retainedPair||existing.Location!=location
            ||existing.FromMigration!=SlotHistoryPrior||existing.ToMigration!=SlotHistoryNext||existing.OldLogical!=oldLogical||existing.Logical!=verified.Logical
            || !V8SlotHistoryMaintenance.Equal(V8StandardLocalBindingGate.Encode(existing.Maintenance),maintenanceMarker)
            || !V8SlotHistoryMaintenance.Equal(V8StandardLocalBindingGate.Encode(existing.Desired),desiredMarker)||!existing.Cuts.SequenceEqual(cuts)))
            throw new InvalidDataException("Durable upgrade intent differs from independently proven authority.");

        async Task<bool> DbMatches(byte[] expectedMarker,CancellationToken token)
        { var row=await V8StandardLocalEmptyLifecycle.Rows(db).SingleOrDefaultAsync(token);
          return row is not null&&V8SlotHistoryMaintenance.Equal(V8StandardLocalBindingGate.Encode(row),expectedMarker); }
        async Task<bool> Ordered(byte[] previous,byte[] next)=>V8SlotHistoryMaintenance.IsOrderedTransition(
            await V8WriterStorageAdmission.ReadAsync(legacy,ct),await V8WriterStorageAdmission.ReadAsync(objects,ct),previous,next,true);
        async Task RequirePhaseAsync(byte[] current,bool before)
        {
            if(current.AsSpan().SequenceEqual(oldMarker))
            {if(!before||!await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(legacy,objects,oldMarker,ct))throw new InvalidDataException("Unexpected old authority phase.");}
            else if(current.AsSpan().SequenceEqual(maintenanceMarker))
            {if(before ? !await Ordered(oldMarker,maintenanceMarker):!await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(legacy,objects,maintenanceMarker,ct))throw new InvalidDataException("Unexpected maintenance marker phase.");}
            else if(current.AsSpan().SequenceEqual(desiredMarker))
            {if(before||!await Ordered(maintenanceMarker,desiredMarker))throw new InvalidDataException("Unexpected migrated authority phase.");}
            else throw new InvalidDataException("Unknown upgrade authority remains blocked.");
            if(!await DbMatches(current,ct)||await db.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync(ct)
                ||await legacy.ExistsAsync(CanonicalStorageAdmission.Key,ct)||await objects.ExistsAsync(CanonicalStorageAdmission.Key,ct))
                throw new InvalidDataException("The exact standard upgrade authority changed or conflicts.");
        }
        byte[] phase=V8StandardLocalBindingGate.Encode(await V8StandardLocalEmptyLifecycle.Rows(db).SingleAsync(ct));
        await RequirePhaseAsync(phase,sourceBefore);
        if(!resuming && !phase.AsSpan().SequenceEqual(oldMarker))throw new InvalidDataException("Initial migration requires the old closed binding.");
        if(!resuming)
        {
            await using var intent=new FileStream(Path.Combine(work,"intent.json"),FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough);
            await JsonSerializer.SerializeAsync(intent,expected,V8SlotHistoryMaintenance.IntentJson,ct);
            await intent.FlushAsync(ct);intent.Flush(flushToDisk:true);
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.IntentDurable);
        }
        if(phase.AsSpan().SequenceEqual(oldMarker))
        {
            await using var tx=await db.Database.BeginTransactionAsync(ct);
            await RequirePhaseAsync(phase,true);
            await RequireExactSlotMigrationSchemaAsync(db,true,ct);
            await RequireRetainedAndLiveUnchangedAsync(true,ct);
            await ReplaceDbAsync(db,old,maintenance,ct);
            await tx.CommitAsync(ct);
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.MaintenanceDb);
            phase=maintenanceMarker;
        }
        if(phase.AsSpan().SequenceEqual(maintenanceMarker)&&sourceBefore)
        {
            if(!await V8SlotHistoryMaintenance.ConvergeMarkersAsync(legacy,objects,oldMarker,maintenanceMarker,
                token=>DbMatches(maintenanceMarker,token),ct,i=>observeTransition?.Invoke(i==1?V8SlotHistoryTransitionPoint.MaintenanceFirstMarker:V8SlotHistoryTransitionPoint.MaintenanceSecondMarker)))throw new InvalidDataException("Incomplete exact maintenance transition remains blocked.");
            await RequireExactAsync(db,legacy,objects,maintenanceMarker,ct);
            await RequireRetainedAndLiveUnchangedAsync(true,ct);
            await db.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryNext,ct);
            await RequireExactSlotMigrationSchemaAsync(db,false,ct);sourceBefore=false;
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.SchemaMigrated);
        }
        await using(var tx=await db.Database.BeginTransactionAsync(ct))
        {
            await RequirePhaseAsync(phase,false);
            await RequireRetainedAndLiveUnchangedAsync(false,ct);
            var actual=await VerifyAsync(layout,objects,cuts,budget,ct);
            if(actual.Digest!=verified.Digest||actual.Owners!=verified.Owners)throw new InvalidDataException("The migrated physical source differs from the independently verified candidate.");
            bool changed=phase.AsSpan().SequenceEqual(maintenanceMarker);
            if(changed){await ReplaceDbAsync(db,maintenance,desired,ct);phase=desiredMarker;}
            await tx.CommitAsync(ct);
            if(changed)observeTransition?.Invoke(V8SlotHistoryTransitionPoint.ClosedDb);
        }
        if(!phase.AsSpan().SequenceEqual(desiredMarker)||!await V8SlotHistoryMaintenance.ConvergeMarkersAsync(legacy,objects,maintenanceMarker,desiredMarker,
            token=>DbMatches(desiredMarker,token),ct,i=>observeTransition?.Invoke(i==1?V8SlotHistoryTransitionPoint.ClosedFirstMarker:V8SlotHistoryTransitionPoint.ClosedSecondMarker)))throw new InvalidDataException("Incomplete exact migrated closed transition remains blocked.");
        await RequireExactAsync(db,legacy,objects,desiredMarker,ct);
    }

    private static async Task RequireExactSlotMigrationSchemaAsync(AppDbContext db, bool before, CancellationToken ct)
    {
        var migrations = db.Database.GetMigrations().ToArray();
        if (migrations.Length < 2 || migrations[^2] != SlotHistoryPrior || migrations[^1] != SlotHistoryNext)
            throw new InvalidDataException("Unsupported exact slot-history migration transition.");
        var applied = await db.Database.GetAppliedMigrationsAsync(ct);
        if (!applied.SequenceEqual(before ? migrations[..^1] : migrations))
            throw new InvalidDataException("The SQLite schema is not at the exact supported migration boundary.");
    }

    private static async Task SnapshotUpgradeDatabaseAsync(string source, string target, CancellationToken ct)
    {
        V8NormalReadAdmission.RejectLink(source); V8NormalReadAdmission.RejectLink(source + "-wal");
        V8NormalReadAdmission.RejectLink(target);
        long length = new FileInfo(source).Length;
        long wal = File.Exists(source + "-wal") ? new FileInfo(source + "-wal").Length : 0;
        if (length <= 0 || length > MaxUpgradeDatabaseBytes || wal > MaxUpgradeDatabaseBytes - length
            || File.Exists(target) || Directory.Exists(target))
            throw new InvalidDataException("A bounded detached source and absent snapshot target are required.");
        string Connect(string path, SqliteOpenMode mode) => new SqliteConnectionStringBuilder
            { DataSource = path, Mode = mode, Pooling = false }.ConnectionString;
        await using var from = new SqliteConnection(Connect(source, SqliteOpenMode.ReadOnly));
        await using var to = new SqliteConnection(Connect(target, SqliteOpenMode.ReadWriteCreate));
        await from.OpenAsync(ct); await to.OpenAsync(ct);
        ct.ThrowIfCancellationRequested();
        from.BackupDatabase(to);
        ct.ThrowIfCancellationRequested();
        if (new FileInfo(target).Length > MaxUpgradeDatabaseBytes)
            throw new InvalidDataException("The independent upgrade snapshot exceeds the bound.");
    }
}
