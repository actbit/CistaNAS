using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Offline-only reclamation of exact certified, abandoned sequential ciphertext.
/// No published generation, database row, reservation credit, automatic trigger, or live
/// writer path is altered. The operator must maintain stopped/drained provider access and
/// retain both independent backup pairs through the operation and verification.</summary>
internal static class V8OfflineSequentialOrphanReclamation
{
    internal sealed record Plan(V8SequentialReservation Request, V8ExpectedSnapshot Prior,
        V8ExpectedSnapshot Current, V8SlotSignerPin Owner, string SourceIdentity,
        string PriorIdentity, string CurrentIdentity, string PriorLogicalSha256,
        string CurrentLogicalSha256, string PriorReferenceSha256,
        V8OfflineSequentialAbandonment.Inventory Inventory);
    internal enum Result { Refused, AlreadyAbsent, Reclaimed }

    internal static async Task<Plan?> PrepareAsync(AppDbContext live, IStorageProvider liveObjects,
        AppDbContext priorDb, IStorageProvider priorObjects, V8ExpectedSnapshot prior,
        AppDbContext currentDb, IStorageProvider currentObjects, V8ExpectedSnapshot current,
        V8SlotSignerPin pin, V8SequentialReservation request, bool stoppedAndDrained,
        bool bothBackupPairsRetained, CancellationToken ct = default)
    {
        if (!stoppedAndDrained || !bothBackupPairsRetained || request.InitialName is not null
            || prior.DeploymentId != current.DeploymentId || prior.VolumeId != current.VolumeId
            || prior.KeyEpoch != current.KeyEpoch || prior.CatalogRevision > current.CatalogRevision
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(live, priorDb)
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(live, currentDb)
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(priorDb, currentDb)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveObjects, priorObjects)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveObjects, currentObjects)
            || !V8OfflineSequentialAbandonment.DistinctProviders(priorObjects, currentObjects)
            || new[] { live, priorDb, currentDb }.Any(d => d.ChangeTracker.HasChanges()
                || d.Database.CurrentTransaction is not null)
            || System.Transactions.Transaction.Current is not null)
            return null;

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var stop = deadline.Token;
        var inventory = await V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, liveObjects,
            currentDb, currentObjects, current, pin, request, true, stop);
        if (inventory is null) return null;

        // Match the entire V8 logical cut, in addition to independently verifying
        // all committed references and bytes. No exclusion is permitted.
        var logical = await V8StoppedNamedInitialLogicalCut.ComputeAsync(live, null, stop);
        if (logical != await V8StoppedNamedInitialLogicalCut.ComputeAsync(currentDb, null, stop))
            return null;
        var row = await V8SequentialCommitBinding.FindAdmissionAsync(live, request.Target.File, request.SaveId, stop);
        if (row is null || row.AbandonedPriorRevision != prior.CatalogRevision) return null;
        var priorReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(priorDb,
            priorObjects, prior, pin, stop);
        if (priorReport.ReferencedCiphertextSetSha256 is not { Length: 64 } priorReference)
            return null;
        var priorLogical = await V8StoppedNamedInitialLogicalCut.ComputeAsync(priorDb, null, stop);

        // The signed current pair and older retained pair independently prove
        // absence of these exact save-scoped keys. No prefix delete or unbound
        // key is ever eligible. Check the complete prefix including unexpected keys.
        var prefix = inventory.Ordinals[0].ObjectKey;
        prefix = prefix[..(prefix.LastIndexOf('/') + 1)];
        if ((await priorObjects.ListAsync(prefix, stop)).Count != 0) return null;
        foreach (var entry in inventory.Ordinals)
            if (!await V8OfflineSequentialAbandonment.ObserveAbsentAsync(priorObjects, entry.ObjectKey, stop))
                return null;

        return new(request, prior, current, pin, liveObjects.RecoveryIdentity, priorObjects.RecoveryIdentity,
            currentObjects.RecoveryIdentity, priorLogical, logical, priorReference, inventory);
    }

    internal static async Task<Result> ReclaimAsync(Plan planned, AppDbContext live, IStorageProvider liveObjects,
        AppDbContext priorDb, IStorageProvider priorObjects, AppDbContext currentDb, IStorageProvider currentObjects,
        bool stoppedAndDrained, bool bothBackupPairsRetained, CancellationToken ct = default)
    {
        if (!stoppedAndDrained || !bothBackupPairsRetained) return Result.Refused;
        // Rebuild the proof immediately before any physical deletion. A changed
        // inventory (including partial previous completion) requires a fresh plan.
        var fresh = await PrepareAsync(live, liveObjects, priorDb, priorObjects, planned.Prior,
            currentDb, currentObjects, planned.Current, planned.Owner, planned.Request, true, true, ct);
        if (fresh is null || !SameCut(planned, fresh)
            || !planned.Inventory.Ordinals.SequenceEqual(fresh.Inventory.Ordinals))
            return Result.Refused;
        if (fresh.Inventory.AllOrdinalsAbsent) return Result.AlreadyAbsent;

        foreach (var entry in fresh.Inventory.Ordinals.Where(x =>
            x.State == V8OfflineSequentialAbandonment.InventoryState.VerifiedPresent))
        {
            ct.ThrowIfCancellationRequested();
            if (entry.BoundCiphertextLength is not int length || entry.BoundCiphertextSha256 is not { Length: 64 } digest)
                throw new InvalidDataException("The certified orphan lacks its exact ciphertext binding.");
            byte[] ciphertext = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(liveObjects,
                entry.ObjectKey, new(entry.Ordinal, length, Convert.FromHexString(digest)), ct);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(ciphertext);
            // The stopped/drained precondition is mandatory: storage offers no
            // portable conditional delete, so there must be no concurrent I/O.
            await liveObjects.DeleteAsync(entry.ObjectKey, ct);
            if (!await V8OfflineSequentialAbandonment.ObserveAbsentAsync(liveObjects, entry.ObjectKey, ct))
                throw new IOException("The exact orphan deletion could not be independently observed.");
        }
        var after = await PrepareAsync(live, liveObjects, priorDb, priorObjects, planned.Prior,
            currentDb, currentObjects, planned.Current, planned.Owner, planned.Request, true, true, ct);
        // All database rows, prior and current reference digests, and reserved
        // bytes must remain identical; only VerifiedPresent becomes BoundAbsent.
        var expected = fresh.Inventory.Ordinals.Select(x =>
            x.State == V8OfflineSequentialAbandonment.InventoryState.VerifiedPresent
                ? x with { State = V8OfflineSequentialAbandonment.InventoryState.BoundAbsent } : x);
        if (after is null || !SameCut(fresh, after) || !after.Inventory.AllOrdinalsAbsent
            || !expected.SequenceEqual(after.Inventory.Ordinals))
            throw new IOException("Post-reclamation independent verification failed; no capacity credit is available.");
        return Result.Reclaimed;
    }

    private static bool SameCut(Plan a, Plan b)
        => a.Request == b.Request && a.Prior == b.Prior && a.Current == b.Current && a.Owner == b.Owner
            && a.SourceIdentity == b.SourceIdentity && a.PriorIdentity == b.PriorIdentity
            && a.CurrentIdentity == b.CurrentIdentity && a.PriorLogicalSha256 == b.PriorLogicalSha256
            && a.CurrentLogicalSha256 == b.CurrentLogicalSha256 && a.PriorReferenceSha256 == b.PriorReferenceSha256
            && a.Inventory.VerifiedCurrentReferenceSetSha256 == b.Inventory.VerifiedCurrentReferenceSetSha256
            && a.Inventory.StillReservedCiphertextBytes == b.Inventory.StillReservedCiphertextBytes;
}
