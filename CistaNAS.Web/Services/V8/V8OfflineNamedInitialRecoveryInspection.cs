using System.Security.Cryptography;
using System.Text;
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
    internal sealed record Result(int UnstagedOrdinals, long StillReservedCiphertextBytes, string VerifiedReferenceSetSha256,
        string VerifiedLogicalCutSha256);
    internal enum Certification { Recorded, AlreadyRecorded, Refused }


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
        string priorLogical = await V8StoppedNamedInitialLogicalCut.ComputeAsync(independentlyRestoredPrior, null, ct);

        var row = await FindAsync(live, request, ct);
        if (row is null || !await MatchesUnstagedAsync(live, row, expected, pin, request, ct)
            || await V8StoppedNamedInitialLogicalCut.ComputeAsync(live, request, ct) != priorLogical)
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
            || !await AllAbsentAsync(priorObjects, request, count, ct)
            || await V8StoppedNamedInitialLogicalCut.ComputeAsync(independentlyRestoredPrior, null, ct) != priorLogical
            || await V8StoppedNamedInitialLogicalCut.ComputeAsync(live, request, ct) != priorLogical)
            return null;
        return new(count, after.ReservedCiphertextBytes, digest, priorLogical);
    }

    /// <summary>Offline terminal marker for one exact never-staged directly
    /// named G1. Keeps every reservation and byte charged. A new independently
    /// verified post-marker pair is required; this is not a runtime operation.</summary>
    internal static async Task<Certification> CertifyAsync(AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, V8SequentialReservation request, bool allWritersStoppedAndProviderDrained,
        bool operatorConfirmedPriorPairRetained, CancellationToken ct = default, V8PairVerificationBudget? budget = null)
    {
        if (!allWritersStoppedAndProviderDrained || !operatorConfirmedPriorPairRetained
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(live, independentlyRestoredPrior)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveObjects, priorObjects)
            || live.ChangeTracker.HasChanges() || independentlyRestoredPrior.ChangeTracker.HasChanges()
            || live.Database.CurrentTransaction is not null || independentlyRestoredPrior.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null || !ValidRequest(request, expected))
            return Certification.Refused;
        request = request.FreezeInitialName();
        var existing = await FindAsync(live, request, ct);
        if (existing?.NamedInitialAbandonedInventorySha256 is not null)
        {
            // Exact replay is evidence-only, never re-stamps the prior cut.
            var terminal = await VerifyTerminalAsync(live, existing, expected, pin, ct);
            if (terminal is null || !V8SequentialInitialNameBinding.Matches(existing, request)
                || terminal.Length != request.Length || existing.AbandonedCatalogRevision != expected.CatalogRevision
                || !await NoCandidateStateAsync(independentlyRestoredPrior, request, includeAdmission: true, ct))
                return Certification.Refused;
            var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                independentlyRestoredPrior, priorObjects, expected, pin, ct, budget);
            var current = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(live, liveObjects, expected, pin, ct, budget);
            if (current != prior || prior.ReferencedCiphertextSetSha256 is not { Length: 64 } priorDigest
                || !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(priorDigest), existing.AbsenceObservedReferenceSetSha256!)
                || !await VerifyAbsentAsync(priorObjects, request, ct))
                return Certification.Refused;
            string priorLogical = await V8StoppedNamedInitialLogicalCut.ComputeAsync(independentlyRestoredPrior, null, ct);
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(priorLogical), existing.NamedInitialAbandonedLogicalCutSha256!)
                || await V8StoppedNamedInitialLogicalCut.ComputeAsync(live, request, ct) != priorLogical)
                return Certification.Refused;
            return Certification.AlreadyRecorded;
        }
        var evidence = await InspectAsync(live, liveObjects, independentlyRestoredPrior, priorObjects, expected,
            pin, request, allWritersStoppedAndProviderDrained, ct, budget);
        if (evidence is null) return Certification.Refused;

        // The explicit external stopped/provider-drained prerequisite spans
        // inspection and this short DB authority transaction. No provider IO
        // occurs in the transaction and no existing data reference is switched.
        await using var tx = await live.Database.BeginTransactionAsync(ct);
        var authority = live.V8VolumeAuthorities.Where(v => v.DeploymentId == expected.DeploymentId
            && v.VolumeId == expected.VolumeId && v.KeyEpoch == expected.KeyEpoch && v.OwnerId == pin.UserId
            && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == expected.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return Certification.Refused;
        var f = request.Target.File;
        var rows = live.Set<V8SequentialAdmissionRecord>().Where(r => r.DeploymentId == f.DeploymentId
            && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == request.SaveId);
        var row = await rows.AsNoTracking().SingleOrDefaultAsync(ct);
        if (row is null || row.ReservedCiphertextBytes != evidence.StillReservedCiphertextBytes
            || !await MatchesUnstagedAsync(live, row, expected, pin, request, ct)
            || await live.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == f.DeploymentId
                && r.VolumeId == f.VolumeId && (r.AdmissionOnlyCreditCatalogRevision != null || r.NamedInitialAbandonedInventorySha256 != null), ct))
            return Certification.Refused;
        var otherRows = await live.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
                && (r.FileId != f.FileId || r.SaveId != request.SaveId))
            .Take(V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions + 1).ToArrayAsync(ct);
        if (!await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(live, f, pin.UserId, otherRows, ct))
            return Certification.Refused;
        byte[] reference = Convert.FromHexString(evidence.VerifiedReferenceSetSha256);
        byte[] logical = Convert.FromHexString(evidence.VerifiedLogicalCutSha256);
        byte[] inventory = InventoryDigest(row, expected.CatalogRevision, reference, logical);
        if (await rows.Where(r => r.ReadyCommitSha256 == null && r.AbandonedCatalogRevision == null
                && r.AbandonedPriorRevision == null && r.NamedInitialAbandonedInventorySha256 == null
                && r.NamedInitialAbandonedLogicalCutSha256 == null && r.AbsenceObservedCatalogRevision == null && r.AdmissionOnlyCreditCatalogRevision == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.AbandonedCatalogRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbandonedPriorRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbsenceObservedCatalogRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbsenceObservedReferenceSetSha256, reference)
                .SetProperty(r => r.NamedInitialAbandonedInventorySha256, inventory)
                .SetProperty(r => r.NamedInitialAbandonedLogicalCutSha256, logical), ct) != 1)
            return Certification.Refused;
        await tx.CommitAsync(ct);
        return Certification.Recorded;
    }

    internal static async Task<V8SequentialReservation?> VerifyTerminalAsync(AppDbContext db,
        V8SequentialAdmissionRecord row, V8ExpectedSnapshot expected, V8SlotSignerPin pin, CancellationToken ct)
    {
        if (row.DeploymentId != expected.DeploymentId || row.VolumeId != expected.VolumeId
            || row.KeyEpoch != expected.KeyEpoch || row.OwnerId != pin.UserId || row.FormatVersion != 1
            || row.ExpectedGeneration != 0 || row.InitialOverlayDraftId is not null || row.InitialCommittedCompact is not null
            || row.ReadyCommitSha256 is not null
            || row.AbandonedCatalogRevision is not long cut || cut < 0 || cut > expected.CatalogRevision
            || row.AbandonedPriorRevision != cut || row.AbsenceObservedCatalogRevision != cut
            || row.AbsenceObservedReferenceSetSha256 is not { Length: 32 } reference
            || row.NamedInitialAbandonedInventorySha256 is not { Length: 32 } inventory
            || row.NamedInitialAbandonedLogicalCutSha256 is not { Length: 32 } logical
            || row.AdmissionOnlyCreditCatalogRevision is not null || row.AdmissionOnlyCreditPriorSetSha256 is not null
            || V8SequentialInitialNameBinding.Decode(row.InitialAuthenticatedName) is not { } name)
            return null;
        var f = new V8FileDekContext(row.DeploymentId, row.VolumeId, row.FileId, row.KeyEpoch);
        var request = new V8SequentialReservation(new(f, 1), row.SaveId, row.ExpectedPlaintextLength,
            V8SequentialSavePreparation.PlainChunkLimit, name);
        if (!ValidRequest(request, expected)
            || row.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(request.Length, request.PlainChunkBytes)
            || !CryptographicOperations.FixedTimeEquals(InventoryDigest(row, cut, reference, logical), inventory))
            return null;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, f.DeploymentId, pin.UserId, ct);
        // The abandoned name was never published. Verify its original signature,
        // not a current parent/collision rule (a later distinct file may reuse the name).
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, f.DeploymentId, pin.UserId, pin.Fingerprint, out _)
            || !V8NamespaceRecords.Verify(name.Mutation, pin, card, name)
            || await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == f.DeploymentId && a.VolumeId == f.VolumeId
                && (a.FileId == f.FileId || a.SaveId == request.SaveId)
                && (a.FileId != f.FileId || a.SaveId != request.SaveId), ct)
            || !await NoCandidateStateAsync(db, request, includeAdmission: false, ct))
            return null;
        return request;
    }

    private static byte[] InventoryDigest(V8SequentialAdmissionRecord row, long cut, byte[] reference, byte[] logical)
    {
        using var bytes = new MemoryStream();
        using var writer = new BinaryWriter(bytes, Encoding.UTF8, leaveOpen: true);
        writer.Write("CistaNAS/v8/named-initial-terminal/1");
        writer.Write(row.DeploymentId.ToByteArray()); writer.Write(row.VolumeId.ToByteArray());
        writer.Write(row.FileId.ToByteArray()); writer.Write(row.SaveId.ToByteArray());
        writer.Write(row.OwnerId); writer.Write(row.FormatVersion); writer.Write(row.KeyEpoch);
        writer.Write(row.ExpectedGeneration); writer.Write(row.ExpectedPlaintextLength); writer.Write(row.ReservedCiphertextBytes);
        writer.Write(cut);
        writer.Write(row.InitialAuthenticatedName!.Length); writer.Write(row.InitialAuthenticatedName);
        writer.Write(reference);
        writer.Write(logical);
        writer.Flush();
        return SHA256.HashData(bytes.ToArray());
    }

    internal static Task<bool> VerifyAbsentAsync(IStorageProvider storage, V8SequentialReservation request, CancellationToken ct)
        => AllAbsentAsync(storage, request, Ordinals(request), ct);

    // Runtime may ignore only the exact terminal reservation whose durable
    // proof was checked during the stopped writer admission. No quota or
    // object is released. Invalid/missing marker fields stay fenced.
    internal static async Task<bool> IsVerifiedRuntimeTerminalAsync(AppDbContext db,
        V8SequentialAdmissionRecord row, CancellationToken ct)
    {
        if (row.NamedInitialAbandonedInventorySha256 is not { Length: 32 }
            || row.NamedInitialAbandonedLogicalCutSha256 is not { Length: 32 }) return false;
        var authority = await db.V8VolumeAuthorities.AsNoTracking().SingleOrDefaultAsync(v =>
            v.DeploymentId == row.DeploymentId && v.VolumeId == row.VolumeId
            && v.KeyEpoch == row.KeyEpoch && v.OwnerId == row.OwnerId && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion, ct);
        if (authority?.CatalogRevision is not long revision || revision < 0) return false;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, row.DeploymentId, row.OwnerId, ct);
        return card is not null && await VerifyTerminalAsync(db, row,
            new(row.DeploymentId, row.VolumeId, row.KeyEpoch, revision),
            new(row.OwnerId, card.Fingerprint), ct) is not null;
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
            || row.NamedInitialAbandonedInventorySha256 is not null || row.NamedInitialAbandonedLogicalCutSha256 is not null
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
