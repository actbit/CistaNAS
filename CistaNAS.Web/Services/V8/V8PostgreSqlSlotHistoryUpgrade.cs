using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace CistaNAS.Web.Services.V8;

// Same-physical-location stopped schema transition. Unlike initial Prepare,
// this never creates an authority or accepts a copied closed claim as live.
// No writer instance is returned and neither retained nor source objects
// are deleted. A partial transition stays blocked under existing markers.
internal static partial class V8PostgreSqlWriterAdmission
{
    private const string SlotHistoryPgPrior = "20261228220801_V8ExpandedInitialOverlayCandidates";
    private const string SlotHistoryPgNext = "20270102031001_V8ReceiverSlotPolicyHistory";

    private sealed record PgSlotHistoryIntent(string Format,string Identity,string PriorLogical,string NewLogical,
        State Old,State Maintenance,State Closed,V8QuiescedLocalPair.VolumeCut[] Cuts,string From,string To,
        V8MixedLegacyCutVerifier.ObjectsCut Objects,V8MixedLegacyCutVerifier.Cut? Legacy);

    internal static async Task UpgradeSlotHistoryClosedAsync(AppDbContext sourceDb, IStorageProvider liveV8,
        AppDbContext retainedDb, AppDbContext candidateDb, AppDbContext projectionDb,
        IStorageProvider retainedV8, IStorageProvider retainedHistory, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> suppliedCuts,
        string newIntentPath, bool allWritersStoppedAndRetainedIndependent, V8PairVerificationBudget budget,
        bool explicitlyQualifyCompatibleS3, V8MixedLegacyStorageSet? mixed, CancellationToken ct, bool resumeExactIntent=false,Action<V8SlotHistoryTransitionPoint>? observeTransition=null)
    {
        if (!allWritersStoppedAndRetainedIndependent || liveV8 is not S3StorageProvider
            || retainedV8 is not LocalStorageProvider || retainedHistory is not LocalStorageProvider
            || !V8OfflineSequentialAbandonment.DistinctProviders(retainedV8, retainedHistory)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveV8, retainedV8)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveV8, retainedHistory))
            throw new InvalidDataException("Explicit stopped, independently retained PostgreSQL/S3 source and history are required.");
        IStorageProvider? retainedLegacy = mixed?.RequireRetained(liveV8, retainedV8);
        if (retainedLegacy is not null && !V8OfflineSequentialAbandonment.DistinctProviders(retainedLegacy, retainedHistory))
            throw new InvalidDataException("The retained legacy and history locations must differ.");
        if(!Path.IsPathFullyQualified(newIntentPath))throw new InvalidDataException("Absolute independent upgrade intent path required.");
        newIntentPath=Path.GetFullPath(newIntentPath);
        _=V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(newIntentPath)!);
        V8NormalReadAdmission.RejectLink(newIntentPath);
        foreach(var copy in new[]{retainedV8,retainedHistory,retainedLegacy}.OfType<IStorageProvider>())
        {
            var pair=JsonSerializer.Deserialize<string[]>(copy.RecoveryIdentity);
            if(pair is not ["local",var dir] || Path.GetDirectoryName(dir) is not { } parent
                || V8NormalReadAdmission.Within(newIntentPath,parent))
                throw new InvalidDataException("Intent cannot mutate the retained pair.");
        }
        PgSlotHistoryIntent? existing=resumeExactIntent
            ?await V8SlotHistoryMaintenance.ReadIntentAsync<PgSlotHistoryIntent>(newIntentPath,ct):null;
        if(existing is not null && (existing.Old is null || existing.Maintenance is null || existing.Closed is null || existing.Cuts is null || existing.Objects is null))
            throw new InvalidDataException("Incomplete durable upgrade intent.");
        if(!resumeExactIntent && (File.Exists(newIntentPath)||Directory.Exists(newIntentPath)))
            throw new InvalidDataException("An existing intent requires explicit stopped recovery.");
        var applied=await sourceDb.Database.GetAppliedMigrationsAsync(ct);
        bool sourceBefore=!applied.SequenceEqual(sourceDb.Database.GetMigrations());
        if(!resumeExactIntent && !sourceBefore)throw new InvalidDataException("The initial upgrade requires the exact prior schema.");
        AppDbContext[] databases = [sourceDb, retainedDb, candidateDb, projectionDb];
        for (int i=0; i<databases.Length; i++)
        {
            await RequireSlotHistoryPgSchemaAsync(databases[i], before:i!=0||sourceBefore, ct);
            for (int j=0; j<i; j++)
                await RequireIndependentDatabaseAsync(databases[j], databases[i], ct);
        }
        string identity = Bind(await IdentityAsync(sourceDb, ct), liveV8, mixed);
        var old = await ReadDbAsync(retainedDb, ct);
        if (old is null || old.WriterId is not null || old.StorageIdentitySha256 != identity
            || !resumeExactIntent && !await BothAsync(sourceDb,liveV8,old,ct,mixed))
            throw new InvalidDataException("Exact closed original physical claim required; a copy cannot authorize migration.");
        var cuts = Freeze(suppliedCuts);
        if (old.DeploymentId != cuts[0].Expected.DeploymentId || old.VerifiedOwnerSetSha256 != OwnerSetDigest(cuts))
            throw new InvalidDataException("The independent prior owner roster differs.");
        foreach (var independent in new[]{retainedDb,candidateDb,projectionDb})
            if (await ReadDbAsync(independent,ct)!=old)
                throw new InvalidDataException("Each separate restore must contain the exact independently retained old closed row.");
        foreach(var copy in new[]{retainedV8,retainedHistory,retainedLegacy}.OfType<IStorageProvider>())
            if(await V8WriterStorageAdmission.ReadAsync(copy,ct) is not null || await copy.ExistsAsync(CanonicalStorageAdmission.Key,ct))
                throw new InvalidDataException("An independent backup must never inherit a live marker.");
        string priorLogical = await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(retainedDb,ct);
        string priorLegacy = await V8PostgreSqlLogicalCut.ComputeLegacyAsync(retainedDb,ct);
        if(sourceBefore && priorLogical!=await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(sourceDb,ct)
            || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(sourceDb,ct))
            throw new InvalidDataException("The stopped source differs from the prior retained database.");
        foreach (var copy in new[]{retainedDb,candidateDb,projectionDb})
            if(priorLogical != await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(copy,ct)
                || priorLegacy != await V8PostgreSqlLogicalCut.ComputeLegacyAsync(copy,ct))
                throw new InvalidDataException("The complete prior database differs from the closed source.");

        // Full live inventory is unchanged by this transition; all signed
        // current and retained historical references are independently verified.
        var originalObjects = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8,budget.MaxCiphertextBytes,ct);
        var originalLegacy = mixed is null ? null : sourceBefore
            ? await V8MixedLegacyCutVerifier.ComputePreviousSlotHistoryAsync(sourceDb,mixed.Live,mixed.Budget,ct)
            : await V8MixedLegacyCutVerifier.ComputeAsync(sourceDb,mixed.Live,true,mixed.Budget,ct);

        foreach(var candidate in new[]{candidateDb,projectionDb})
        {
            await candidate.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryPgNext,ct);
            await RequireSlotHistoryPgSchemaAsync(candidate,before:false,ct);
            if(await candidate.Set<V8SlotPolicyHistoryRecord>().AnyAsync(ct)
                || await candidate.Set<V8SlotVolume>().AnyAsync(v=>v.PolicyGeneration!=null,ct))
                throw new InvalidDataException("The additive schema must not create histories or bind old grants.");
        }
        string newLogical = await V8PostgreSqlLogicalCut.ComputeAsync(candidateDb,ct);
        if(newLogical!=await V8PostgreSqlLogicalCut.ComputeAsync(projectionDb,ct)
            || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidateDb,ct)
            || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(projectionDb,ct))
            throw new InvalidDataException("The independently staged migration digests differ.");
        await projectionDb.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryPgPrior,ct);
        await RequireSlotHistoryPgSchemaAsync(projectionDb,before:true,ct);
        if(priorLogical!=await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(projectionDb,ct)
            || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(projectionDb,ct)
            || await ReadDbAsync(projectionDb,ct)!=old)
            throw new InvalidDataException("The separate guarded previous-schema projection differs.");
        var verified = await VerifyDetailedAsync(candidateDb,liveV8,cuts,budget,ct,true,mixed?.Live,mixed?.Budget);
        var independentCut = await VerifyAsync(candidateDb,retainedV8,cuts,budget,ct,true,retainedLegacy,mixed?.Budget);
        if(verified.Cut!=independentCut || verified.Logical!=newLogical || verified.Legacy!=originalLegacy
            || old.VerifiedCutSha256!=CutDigest(verified.Cut.Owners,priorLogical,verified.Reports,verified.Legacy))
            throw new InvalidDataException("The independently verified new cut cannot prove the previous closed authority.");
        _=await V8RetainedDeltaHistorySupplement.VerifyAsync(candidateDb,retainedV8,retainedHistory,cuts,budget,ct);

        async Task RequireUnchangedAsync(bool before)
        {
            if(priorLogical!=await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(retainedDb,ct)
                || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(retainedDb,ct)
                || await ReadDbAsync(retainedDb,ct)!=old || await ReadDbAsync(projectionDb,ct)!=old
                || priorLogical!=await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(projectionDb,ct)
                || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(projectionDb,ct)
                || (before?priorLogical:newLogical)!=(before?await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(sourceDb,ct):await V8PostgreSqlLogicalCut.ComputeAsync(sourceDb,ct))
                || priorLegacy!=await V8PostgreSqlLogicalCut.ComputeLegacyAsync(sourceDb,ct)
                || originalObjects!=await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8,budget.MaxCiphertextBytes,ct)
                || mixed is not null && originalLegacy!=(before?await V8MixedLegacyCutVerifier.ComputePreviousSlotHistoryAsync(sourceDb,mixed.Live,mixed.Budget,ct):await V8MixedLegacyCutVerifier.ComputeAsync(sourceDb,mixed.Live,true,mixed.Budget,ct)))
                throw new InvalidDataException("Retained or live database or ciphertext inventory changed.");
            if(verified.Cut!=await VerifyAsync(candidateDb,retainedV8,cuts,budget,ct,true,retainedLegacy,mixed?.Budget))
                throw new InvalidDataException("Retained candidate changed.");
            _=await V8RetainedDeltaHistorySupplement.VerifyAsync(candidateDb,retainedV8,retainedHistory,cuts,budget,ct);
        }
        await RequireUnchangedAsync(sourceBefore);

        // A maintenance authority is domain-separated from every ordinary
        // active writer. Its exact digest commits to the old and new verified
        // cuts, complete live inventory and the independent durable intent.
        var closed=old with {WriterId=null,Revision=existing?.Closed.Revision??Guid.NewGuid(),VerifiedCutSha256=verified.Cut.Digest};
        Guid writer=existing?.Maintenance.WriterId??V8SlotHistoryMaintenance.NewWriterId();
        Guid revision=existing?.Maintenance.Revision??Guid.NewGuid();
        if(!V8SlotHistoryMaintenance.IsWriter(writer)||revision==Guid.Empty||closed.Revision==Guid.Empty
            || new[]{old.Revision,revision,closed.Revision}.Distinct().Count()!=3)
            throw new InvalidDataException("Invalid exact maintenance identity.");
        var maintenance=old with {WriterId=writer,Revision=revision,VerifiedCutSha256=V8SlotHistoryMaintenance.Digest("postgresql",new
        {identity,old,closed,writer,revision,priorLogical,newLogical,originalObjects,originalLegacy})};
        var expected=new PgSlotHistoryIntent("postgresql-slot-history-upgrade-v2",identity,priorLogical,newLogical,old,maintenance,closed,
            cuts,SlotHistoryPgPrior,SlotHistoryPgNext,originalObjects,originalLegacy);
        if(existing is not null && ((existing with {Cuts=cuts})!=expected || !existing.Cuts.SequenceEqual(cuts)))
            throw new InvalidDataException("Durable upgrade intent differs from independently proven authority.");

        async Task<bool> Ordered(State previous,State next)=>V8SlotHistoryMaintenance.IsOrderedTransition(
            await V8WriterStorageAdmission.ReadAsync(liveV8,ct),mixed is null?null:await V8WriterStorageAdmission.ReadAsync(mixed.Live,ct),
            Encode(previous),Encode(next),mixed is not null);
        async Task RequirePhaseAsync(State current,bool before)
        {
            if(current==old)
            { if(!before||!await BothAsync(sourceDb,liveV8,old,ct,mixed))throw new InvalidDataException("Unexpected old authority phase."); }
            else if(current==maintenance)
            { if(before ? !await Ordered(old,maintenance) : !await BothAsync(sourceDb,liveV8,maintenance,ct,mixed))throw new InvalidDataException("Unexpected maintenance marker phase."); }
            else if(current==closed)
            { if(before||!await Ordered(maintenance,closed))throw new InvalidDataException("Unexpected migrated authority phase."); }
            else throw new InvalidDataException("Unknown upgrade authority remains blocked.");
            if(await ReadDbAsync(sourceDb,ct)!=current)throw new InvalidDataException("The upgrade authority changed.");
        }
        State current=await ReadDbAsync(sourceDb,ct)??throw new InvalidDataException("The physical source claim is absent.");
        await RequirePhaseAsync(current,sourceBefore);
        if(!resumeExactIntent && current!=old)throw new InvalidDataException("An initial transition requires the old exact closed claim.");

        // Qualification is explicit even when recovering a partial transition.
        await QualifyAsync(liveV8,explicitlyQualifyCompatibleS3,ct);
        if(mixed is not null)await QualifyAsync(mixed.Live,explicitlyQualifyCompatibleS3,ct);
        if(!resumeExactIntent)
        {
            await using var intent=new FileStream(newIntentPath,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough);
            await JsonSerializer.SerializeAsync(intent,expected,V8SlotHistoryMaintenance.IntentJson,ct);
            await intent.FlushAsync(ct);intent.Flush(flushToDisk:true);
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.IntentDurable);
        }
        await RequireUnchangedAsync(sourceBefore);
        await RequirePhaseAsync(current,sourceBefore);
        if(current==old)
        {
            if(!await ChangeDbAsync(sourceDb,old,maintenance,ct))throw new InvalidDataException("Exact maintenance DB CAS failed.");
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.MaintenanceDb);
            current=maintenance;
        }
        if(current==maintenance && sourceBefore)
        {
            if(!await V8SlotHistoryMaintenance.ConvergeMarkersAsync(liveV8,mixed?.Live,Encode(old),Encode(maintenance),
                async token=>await ReadDbAsync(sourceDb,token)==maintenance,ct,i=>observeTransition?.Invoke(i==1?V8SlotHistoryTransitionPoint.MaintenanceFirstMarker:V8SlotHistoryTransitionPoint.MaintenanceSecondMarker))
                || !await BothAsync(sourceDb,liveV8,maintenance,ct,mixed))
                throw new InvalidDataException("Incomplete exact maintenance transition remains blocked.");
            await RequireUnchangedAsync(before:true);
            await sourceDb.Database.GetService<IMigrator>().MigrateAsync(SlotHistoryPgNext,ct);
            await RequireSlotHistoryPgSchemaAsync(sourceDb,before:false,ct);
            sourceBefore=false;
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.SchemaMigrated);
        }
        await RequireUnchangedAsync(before:false);
        if(verified.Cut!=await VerifyAsync(sourceDb,liveV8,cuts,budget,ct,true,mixed?.Live,mixed?.Budget))
            throw new InvalidDataException("Migrated live signed cut differs from independent verification.");
        await RequirePhaseAsync(current,before:false);
        if(current==maintenance)
        {
            if(!await ChangeDbAsync(sourceDb,maintenance,closed,ct))throw new InvalidDataException("Exact migrated closed DB CAS failed.");
            observeTransition?.Invoke(V8SlotHistoryTransitionPoint.ClosedDb);
            current=closed;
        }
        if(current!=closed || !await V8SlotHistoryMaintenance.ConvergeMarkersAsync(liveV8,mixed?.Live,Encode(maintenance),Encode(closed),
            async token=>await ReadDbAsync(sourceDb,token)==closed,ct,i=>observeTransition?.Invoke(i==1?V8SlotHistoryTransitionPoint.ClosedFirstMarker:V8SlotHistoryTransitionPoint.ClosedSecondMarker)) || !await BothAsync(sourceDb,liveV8,closed,ct,mixed))
            throw new InvalidDataException("Incomplete exact migrated closed transition remains blocked.");
    }

    private static async Task RequireSlotHistoryPgSchemaAsync(AppDbContext db,bool before,CancellationToken ct)
    {
        if(!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidDataException("Standalone PostgreSQL migration context required.");
        var known=db.Database.GetMigrations().ToArray();
        if(known.Length<2||known[^2]!=SlotHistoryPgPrior||known[^1]!=SlotHistoryPgNext
            || !(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(before?known[..^1]:known))
            throw new InvalidDataException("Exact supported PostgreSQL migration boundary required.");
    }
}
