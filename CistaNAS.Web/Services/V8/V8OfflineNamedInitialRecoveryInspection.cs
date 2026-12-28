using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Read-only, stopped preflight for exactly one unpublished, unstaged,
/// directly named initial reservation. Not a terminal marker, backup acceptance,
/// quota credit, deletion, runtime route, or permission to resume a writer.</summary>
internal static class V8OfflineNamedInitialRecoveryInspection
{
    internal const int MaxInspectedOrdinals = 128;
    internal sealed record Proposal(V8SequentialReservation Request, string ReferenceSetSha256);
    internal sealed record Result(int UnstagedOrdinals, long StillReservedCiphertextBytes, string VerifiedReferenceSetSha256);

    internal static async Task<Result?> InspectAsync(AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, V8SequentialReservation request, bool allWritersStoppedAndProviderDrained,
        CancellationToken ct = default, V8PairVerificationBudget? budget = null)
    {
        if (!allWritersStoppedAndProviderDrained
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(live, independentlyRestoredPrior)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveObjects, priorObjects)
            || live.ChangeTracker.HasChanges() || independentlyRestoredPrior.ChangeTracker.HasChanges()
            || live.Database.CurrentTransaction is not null || independentlyRestoredPrior.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null || !ValidRequest(request, expected))
            return null;
        request = request.FreezeInitialName();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(3));
        ct = deadline.Token;
        // The prior independently restored DB must be the exact same committed
        // cut, before the candidate reservation. It is not inferred from a timestamp.
        if (!await NoCandidateStateAsync(independentlyRestoredPrior, request, includeAdmission: true, ct))
            return null;
        var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
            independentlyRestoredPrior, priorObjects, expected, pin, ct, budget);
        if (prior.ReferencedCiphertextSetSha256 is not { Length: 64 } digest) return null;

        var row = await FindAsync(live, request, ct);
        if (row is null || !await MatchesUnstagedAsync(live, row, expected, pin, request, ct))
            return null;
        int count = Ordinals(request);
        if (!await AllAbsentAsync(liveObjects, request, count, ct)
            || !await AllAbsentAsync(priorObjects, request, count, ct))
            return null;

        // The prospective verifier ignores exactly this authenticated, never-
        // staged row in its ephemeral in-memory row list only. It verifies every
        // committed byte and all other normal invariants, with no copying.
        var current = await V8PairedSnapshotVerifier.VerifyProspectiveNamedInitialAbandonmentAsync(
            live, liveObjects, expected, pin, new(request, digest), ct, budget);
        if (current != prior) return null;

        // Re-read the exact candidate and absence observations after both
        // independent verification passes; caller must keep the provider drained.
        var after = await FindAsync(live, request, ct);
        if (after is null || !await MatchesUnstagedAsync(live, after, expected, pin, request, ct)
            || !await NoCandidateStateAsync(independentlyRestoredPrior, request, includeAdmission: true, ct)
            || !await AllAbsentAsync(liveObjects, request, count, ct)
            || !await AllAbsentAsync(priorObjects, request, count, ct))
            return null;
        return new(count, after.ReservedCiphertextBytes, digest);
    }

    private static int Ordinals(V8SequentialReservation request) =>
        checked((int)Math.Max(1L, (request.Length + request.PlainChunkBytes - 1) / request.PlainChunkBytes));

    private static bool ValidRequest(V8SequentialReservation request, V8ExpectedSnapshot expected)
    {
        var file = request.Target.File;
        return request.Target.ContentGeneration == 1 && request.SaveId != Guid.Empty
            && request.InitialName is not null && request.HasValidInitialNameShape
            && file.DeploymentId == expected.DeploymentId && file.VolumeId == expected.VolumeId
            && file.KeyEpoch == expected.KeyEpoch && file.FileId != Guid.Empty
            && request.PlainChunkBytes == V8SequentialSavePreparation.PlainChunkLimit
            && request.Length >= 0 && request.Length <= (long)MaxInspectedOrdinals * request.PlainChunkBytes;
    }

    private static Task<V8SequentialAdmissionRecord?> FindAsync(AppDbContext db, V8SequentialReservation request, CancellationToken ct)
    {
        var file = request.Target.File;
        return db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(a =>
            a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId
            && a.FileId == file.FileId && a.SaveId == request.SaveId, ct);
    }

    internal static async Task<bool> MatchesUnstagedAsync(AppDbContext db, V8SequentialAdmissionRecord row,
        V8ExpectedSnapshot expected, V8SlotSignerPin pin, V8SequentialReservation request, CancellationToken ct)
    {
        var file = request.Target.File;
        if (!ValidRequest(request, expected) || row.DeploymentId != file.DeploymentId || row.VolumeId != file.VolumeId
            || row.FileId != file.FileId || row.SaveId != request.SaveId || row.OwnerId != pin.UserId
            || row.KeyEpoch != file.KeyEpoch || row.FormatVersion != 1 || row.ExpectedGeneration != 0
            || row.ExpectedPlaintextLength != request.Length
            || row.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(request.Length, request.PlainChunkBytes)
            || row.InitialOverlayDraftId is not null || row.InitialCommittedCompact is not null
            || row.ReadyCommitSha256 is not null || row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null
            || row.AbsenceObservedCatalogRevision is not null || row.AbsenceObservedReferenceSetSha256 is not null
            || row.AdmissionOnlyCreditCatalogRevision is not null || row.AdmissionOnlyCreditPriorSetSha256 is not null
            || !V8SequentialInitialNameBinding.Matches(row, request))
            return false;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, pin.UserId, ct);
        return card is not null && V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, pin.UserId, pin.Fingerprint, out _)
            && await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(db, request.InitialName!, pin.UserId, ct)
                == V8DescriptorWriteResult.Written
            && !await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId
                && (a.FileId == file.FileId || a.SaveId == request.SaveId)
                && (a.FileId != file.FileId || a.SaveId != request.SaveId), ct)
            && await NoCandidateStateAsync(db, request, includeAdmission: false, ct);
    }

    private static async Task<bool> NoCandidateStateAsync(AppDbContext db, V8SequentialReservation request,
        bool includeAdmission, CancellationToken ct)
    {
        var f = request.Target.File;
        return (!includeAdmission || !await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct))
            && !await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8NamespaceNodeRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8InitialOverlayDraftRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8DeltaDraftRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && (a.FileId == f.FileId || a.SaveId == request.SaveId), ct)
            && !await db.Set<V8DeltaChunkRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8DeltaDraftChunkRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8DeltaOverlayPageRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct)
            && !await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId && a.FileId == f.FileId, ct);
    }

    private static async Task<bool> AllAbsentAsync(IStorageProvider storage, V8SequentialReservation request,
        int count, CancellationToken ct)
    {
        string first = V8SequentialStagingService.ObjectKey(request, 0);
        string prefix = first[..(first.LastIndexOf('/') + 1)];
        if ((await storage.ListAsync(prefix, ct)).Count != 0) return false;
        for (int i = 0; i < count; i++)
        {
            if (!await V8OfflineSequentialAbandonment.ObserveAbsentAsync(
                storage, V8SequentialStagingService.ObjectKey(request, i), ct)) return false;
        }
        return (await storage.ListAsync(prefix, ct)).Count == 0;
    }
}
