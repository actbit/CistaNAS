using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Stopped, trusted-operator prerequisite. All writers and provider I/O must be
/// drained and kept stopped around this cell. Does not delete, credit, or publish anything.</summary>
internal static class V8OfflineSequentialAbandonment
{
    internal enum Result { Certified, AlreadyCertified, Refused }

    internal static async Task<Result> CertifyAsync(AppDbContext live, AppDbContext independentlyRestoredPrior,
        IStorageProvider independentlyRestoredPriorObjects, V8ExpectedSnapshot verifiedPrior,
        V8ExpectedSnapshot expectedLive, V8SlotSignerPin independentlyPinnedOwner, V8SequentialReservation request,
        bool operatorConfirmedAllWritersStoppedAndProviderDrained, CancellationToken ct = default)
    {
        var file = request.Target.File;
        if (!operatorConfirmedAllWritersStoppedAndProviderDrained || ReferenceEquals(live, independentlyRestoredPrior)
            || live.ChangeTracker.HasChanges() || live.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null || file.FileId == Guid.Empty || request.SaveId == Guid.Empty
            || file.DeploymentId != expectedLive.DeploymentId || file.VolumeId != expectedLive.VolumeId
            || file.KeyEpoch != expectedLive.KeyEpoch || request.PlainChunkBytes != V8SequentialSavePreparation.PlainChunkLimit
            || verifiedPrior.DeploymentId != expectedLive.DeploymentId || verifiedPrior.VolumeId != expectedLive.VolumeId
            || verifiedPrior.KeyEpoch != expectedLive.KeyEpoch || verifiedPrior.CatalogRevision > expectedLive.CatalogRevision
            || !DistinctIndependentDatabase(live, independentlyRestoredPrior))
            return Result.Refused;
        var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredPrior,
            independentlyRestoredPriorObjects, verifiedPrior, independentlyPinnedOwner, ct);
        if (prior.CatalogRevision != verifiedPrior.CatalogRevision) return Result.Refused;

        await using var tx = await live.Database.BeginTransactionAsync(ct);
        var authority = live.V8VolumeAuthorities.Where(v => v.DeploymentId == expectedLive.DeploymentId
            && v.VolumeId == expectedLive.VolumeId && v.OwnerId == independentlyPinnedOwner.UserId
            && v.KeyEpoch == expectedLive.KeyEpoch && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == expectedLive.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return Result.Refused;
        var rows = live.Set<V8SequentialAdmissionRecord>().Where(a => a.DeploymentId == file.DeploymentId
            && a.VolumeId == file.VolumeId && a.FileId == file.FileId && a.SaveId == request.SaveId);
        var row = await rows.AsNoTracking().SingleOrDefaultAsync(ct);
        if (row is null || !ValidAnchor(row, independentlyPinnedOwner.UserId, expectedLive)
            || row.ExpectedPlaintextLength != request.Length || row.ExpectedGeneration != request.PreviousGeneration
            || row.ReadyCommitSha256 is not null
            || await live.Set<V8SaveOperationReceipt>().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.SaveId == request.SaveId, ct))
            return Result.Refused;
        if (row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null)
            return IsCertified(row, expectedLive) ? Result.AlreadyCertified : Result.Refused;
        if (await rows.Where(a => a.ReadyCommitSha256 == null
                && a.AbandonedCatalogRevision == null && a.AbandonedPriorRevision == null)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.AbandonedCatalogRevision, expectedLive.CatalogRevision)
                .SetProperty(a => a.AbandonedPriorRevision, verifiedPrior.CatalogRevision), ct) != 1)
            return Result.Refused;
        await tx.CommitAsync(ct);
        return Result.Certified;
    }

    internal enum InventoryState { VerifiedPresent, BoundAbsent, UnstagedAbsent }
    internal sealed record InventoryOrdinal(int Ordinal, string ObjectKey, InventoryState State,
        int? BoundCiphertextLength, string? BoundCiphertextSha256);
    internal sealed record Inventory(IReadOnlyList<InventoryOrdinal> Ordinals, long StillReservedCiphertextBytes,
        string VerifiedCurrentReferenceSetSha256)
    {
        internal bool AllOrdinalsAbsent => Ordinals.Count > 0
            && Ordinals.All(o => o.State is InventoryState.BoundAbsent or InventoryState.UnstagedAbsent);
    }

    /// <summary>Read-only stopped-writer inventory, not an object deletion plan or capacity
    /// credit. Require a freshly independently restored current pair and the same certified
    /// admission/ordinal metadata. Refuse unfamiliar keys or unbound present bodies.</summary>
    internal static async Task<Inventory?> InspectCertifiedAsync(AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredCurrent, IStorageProvider restoredObjects, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, V8SequentialReservation request, bool operatorConfirmedAllWritersStoppedAndProviderDrained,
        CancellationToken ct = default)
    {
        if (!operatorConfirmedAllWritersStoppedAndProviderDrained || ReferenceEquals(live, independentlyRestoredCurrent)
            || ReferenceEquals(liveObjects, restoredObjects) || !DistinctIndependentDatabase(live, independentlyRestoredCurrent)
            || live.ChangeTracker.HasChanges() || independentlyRestoredCurrent.ChangeTracker.HasChanges()
            || live.Database.CurrentTransaction is not null || independentlyRestoredCurrent.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null
            || request.Target is not { ContentGeneration: >= 1, File: { } file }
            || file.DeploymentId != expected.DeploymentId || file.VolumeId != expected.VolumeId || file.KeyEpoch != expected.KeyEpoch
            || file.FileId == Guid.Empty || request.SaveId == Guid.Empty
            || request.Length is < 0 or > V8SequentialSavePreparation.MaxPlainLength
            || request.PlainChunkBytes != V8SequentialSavePreparation.PlainChunkLimit)
            return null;

        string sourceIdentity = liveObjects.RecoveryIdentity, backupIdentity = restoredObjects.RecoveryIdentity;
        if (string.IsNullOrWhiteSpace(sourceIdentity) || string.IsNullOrWhiteSpace(backupIdentity)
            || string.Equals(sourceIdentity, backupIdentity, StringComparison.Ordinal)) return null;

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        var stop = deadline.Token;
        var liveReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(live, liveObjects, expected, pin, stop);
        var restoredReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredCurrent,
            restoredObjects, expected, pin, stop);
        if (string.IsNullOrEmpty(liveReport.ReferencedCiphertextSetSha256)
            || liveReport != restoredReport) return null;

        var row = await V8SequentialCommitBinding.FindAdmissionAsync(live, file, request.SaveId, stop);
        var copy = await V8SequentialCommitBinding.FindAdmissionAsync(independentlyRestoredCurrent, file, request.SaveId, stop);
        if (row is null || copy is null || !ValidAnchor(row, pin.UserId, expected) || !ValidAnchor(copy, pin.UserId, expected)
            || !IsCertified(row, expected) || !IsCertified(copy, expected)
            || row.ExpectedPlaintextLength != request.Length || copy.ExpectedPlaintextLength != request.Length
            || row.ExpectedGeneration != request.PreviousGeneration || copy.ExpectedGeneration != request.PreviousGeneration
            || row.ReservedCiphertextBytes != copy.ReservedCiphertextBytes
            || row.AbandonedCatalogRevision != copy.AbandonedCatalogRevision
            || row.AbandonedPriorRevision != copy.AbandonedPriorRevision
            || row.AbsenceObservedCatalogRevision != copy.AbsenceObservedCatalogRevision
            || !SameNullableDigest(row.AbsenceObservedReferenceSetSha256, copy.AbsenceObservedReferenceSetSha256)
            || !SameCreditMarker(row, copy)) return null;

        int count = (int)Math.Max(1L, (request.Length + request.PlainChunkBytes - 1) / request.PlainChunkBytes);
        var bound = await ReadOrdinalsAsync(live);
        var restored = await ReadOrdinalsAsync(independentlyRestoredCurrent);
        if (bound.Length > count || bound.Length != restored.Length) return null;
        for (int i = 0; i < bound.Length; i++)
        {
            var a = bound[i];
            var b = restored[i];
            if (a.Ordinal < 0 || a.Ordinal >= count || a.Ordinal != b.Ordinal
                || i > 0 && a.Ordinal <= bound[i - 1].Ordinal
                || a.CiphertextSha256 is not { Length: 32 } || b.CiphertextSha256 is not { Length: 32 }
                || !a.CiphertextSha256.AsSpan().SequenceEqual(b.CiphertextSha256)
                || a.CiphertextLength != b.CiphertextLength) return null;
            long plain = Math.Min(request.PlainChunkBytes, request.Length - (long)a.Ordinal * request.PlainChunkBytes);
            if (a.CiphertextLength != plain + E2eeCrypto.ChunkOverhead + (a.Ordinal == 0 ? E2eeCrypto.SaltSize : 0))
                return null;
        }

        string[] keys = Enumerable.Range(0, count).Select(i => V8SequentialStagingService.ObjectKey(request, i)).ToArray();
        string prefix = keys[0][..(keys[0].LastIndexOf('/') + 1)];
        var listed = await liveObjects.ListAsync(prefix, stop);
        var present = listed.ToHashSet(StringComparer.Ordinal);
        if (listed.Count != present.Count || present.Any(k => !keys.Contains(k, StringComparer.Ordinal))
            || (await restoredObjects.ListAsync(prefix, stop)).Count != 0) return null;
        var entries = new List<InventoryOrdinal>(count);
        for (int ordinal = 0; ordinal < count; ordinal++)
        {
            string key = keys[ordinal];
            bool exists = await liveObjects.ExistsAsync(key, stop);
            if (exists != present.Contains(key) || !await ObserveAbsentAsync(restoredObjects, key, stop)
                || !exists && !await ObserveAbsentAsync(liveObjects, key, stop)) return null;
            var anchor = bound.SingleOrDefault(x => x.Ordinal == ordinal);
            if (exists)
            {
                if (anchor is null) return null;
                byte[] verified = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(liveObjects, key,
                    new(ordinal, anchor.CiphertextLength, anchor.CiphertextSha256), stop);
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(verified);
            }
            entries.Add(new(ordinal, key, exists ? InventoryState.VerifiedPresent
                : anchor is null ? InventoryState.UnstagedAbsent : InventoryState.BoundAbsent,
                anchor?.CiphertextLength, anchor is null ? null : Convert.ToHexString(anchor.CiphertextSha256)));
        }

        // Reconcile a fresh listing after individual existence/read observations.
        // The caller must still keep all writers and provider operations drained.
        var after = await liveObjects.ListAsync(prefix, stop);
        if (after.Count != present.Count || !present.SetEquals(after)
            || (await restoredObjects.ListAsync(prefix, stop)).Count != 0) return null;
        // Absence and verification are observations only. Every reservation and
        // bound ordinal remains retained; there is no credit, deletion or transition.
        return new(entries.AsReadOnly(), row.ReservedCiphertextBytes, liveReport.ReferencedCiphertextSetSha256!);

        Task<V8SequentialOrdinalRecord[]> ReadOrdinalsAsync(AppDbContext db) => db.Set<V8SequentialOrdinalRecord>().AsNoTracking()
            .Where(a => a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId && a.FileId == file.FileId
                && a.SaveId == request.SaveId).OrderBy(a => a.Ordinal).Take(count + 1).ToArrayAsync(stop);
    }

    internal enum ObservationResult { Observed, AlreadyObserved, Refused }

    /// <summary>Persist the verified absence of an admission-only terminal save.
    /// All writers and provider I/O must stay stopped through the transaction.
    /// The marker is not a credit or a retention certificate. A new, independent
    /// restore taken after the marker is required for any later accounting step.</summary>
    internal static async Task<ObservationResult> RecordAdmissionOnlyAbsenceAsync(AppDbContext live,
        IStorageProvider liveObjects, AppDbContext independentlyRestoredCurrent, IStorageProvider restoredObjects,
        V8ExpectedSnapshot expected, V8SlotSignerPin pin, V8SequentialReservation request,
        bool operatorConfirmedAllWritersStoppedAndProviderDrained, CancellationToken ct = default)
    {
        var inventory = await InspectCertifiedAsync(live, liveObjects, independentlyRestoredCurrent, restoredObjects,
            expected, pin, request, operatorConfirmedAllWritersStoppedAndProviderDrained, ct);
        if (inventory is null || !inventory.AllOrdinalsAbsent
            || inventory.Ordinals.Any(o => o.State != InventoryState.UnstagedAbsent)) return ObservationResult.Refused;
        byte[] digest = Convert.FromHexString(inventory.VerifiedCurrentReferenceSetSha256);
        if (digest.Length != 32) return ObservationResult.Refused;
        var file = request.Target.File;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(1));
        var stop = deadline.Token;
        await using var tx = await live.Database.BeginTransactionAsync(stop);
        var authority = live.V8VolumeAuthorities.Where(v => v.DeploymentId == expected.DeploymentId
            && v.VolumeId == expected.VolumeId && v.OwnerId == pin.UserId && v.KeyEpoch == expected.KeyEpoch
            && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == expected.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), stop) != 1)
            return ObservationResult.Refused;
        var rows = live.Set<V8SequentialAdmissionRecord>().Where(a => a.DeploymentId == file.DeploymentId
            && a.VolumeId == file.VolumeId && a.FileId == file.FileId && a.SaveId == request.SaveId);
        var row = await rows.AsNoTracking().SingleOrDefaultAsync(stop);
        var copy = await V8SequentialCommitBinding.FindAdmissionAsync(independentlyRestoredCurrent, file, request.SaveId, stop);
        if (row is null || copy is null || !ValidAnchor(row, pin.UserId, expected) || !ValidAnchor(copy, pin.UserId, expected)
            || !IsCertified(row, expected) || !IsCertified(copy, expected)
            || row.ExpectedGeneration != request.PreviousGeneration || copy.ExpectedGeneration != request.PreviousGeneration
            || row.ExpectedPlaintextLength != request.Length || copy.ExpectedPlaintextLength != request.Length
            || row.ReservedCiphertextBytes != inventory.StillReservedCiphertextBytes
            || row.ReservedCiphertextBytes != copy.ReservedCiphertextBytes
            || row.AbandonedCatalogRevision != copy.AbandonedCatalogRevision
            || row.AbandonedPriorRevision != copy.AbandonedPriorRevision
            || row.AbsenceObservedCatalogRevision != copy.AbsenceObservedCatalogRevision
            || !SameNullableDigest(row.AbsenceObservedReferenceSetSha256, copy.AbsenceObservedReferenceSetSha256)
            || !SameCreditMarker(row, copy)
            || await HasOrdinalsAsync(live, row, stop) || await HasOrdinalsAsync(independentlyRestoredCurrent, copy, stop)
            || await live.Set<V8SaveOperationReceipt>().AnyAsync(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == request.SaveId, stop))
            return ObservationResult.Refused;
        if (row.AbsenceObservedCatalogRevision is not null || row.AbsenceObservedReferenceSetSha256 is not null)
            return row.AbsenceObservedCatalogRevision == expected.CatalogRevision
                && SameNullableDigest(row.AbsenceObservedReferenceSetSha256, digest)
                ? ObservationResult.AlreadyObserved : ObservationResult.Refused;
        if (await rows.Where(a => a.AbsenceObservedCatalogRevision == null && a.AbsenceObservedReferenceSetSha256 == null
                && a.ReadyCommitSha256 == null && a.AbandonedCatalogRevision == row.AbandonedCatalogRevision
                && a.AbandonedPriorRevision == row.AbandonedPriorRevision)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.AbsenceObservedCatalogRevision, expected.CatalogRevision)
                .SetProperty(a => a.AbsenceObservedReferenceSetSha256, digest), stop) != 1)
            return ObservationResult.Refused;
        await tx.CommitAsync(stop);
        return ObservationResult.Observed;
    }

    internal sealed record AdmissionOnlyCreditAssessment(Guid SaveId, long PriorRevision, long CurrentRevision,
        string VerifiedPriorReferenceSetSha256, string VerifiedCurrentReferenceSetSha256,
        int RetainedReservations, long RetainedCiphertextBytes, long CandidateCiphertextBytes)
    {
        // A preview of arithmetic only; historical records and the actual quota
        // remain unchanged. This result must never authorize releasing a reservation.
        internal int ProjectedCountAfterCredit => RetainedReservations - 1;
        internal long ProjectedBytesAfterCredit => RetainedCiphertextBytes - CandidateCiphertextBytes;
    }

    /// <summary>Read-only accounting review for exactly one never-bound reservation.
    /// Independently verify both the prior cut and a fresh post-observation current
    /// cut while all writers and provider operations remain stopped. Retention is
    /// an explicit operator prerequisite, not guaranteed by this method. No durable
    /// credit, object modification, or admission quota change is performed.</summary>
    internal static async Task<AdmissionOnlyCreditAssessment?> ReviewAdmissionOnlyCreditAsync(
        AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects, V8ExpectedSnapshot prior,
        AppDbContext independentlyRestoredCurrent, IStorageProvider restoredObjects, V8ExpectedSnapshot current,
        V8SlotSignerPin pin, V8SequentialReservation request, bool operatorConfirmedAllWritersStoppedAndProviderDrained,
        bool operatorConfirmedBothBackupPairsRetained, CancellationToken ct = default)
    {
        if (!operatorConfirmedAllWritersStoppedAndProviderDrained || !operatorConfirmedBothBackupPairsRetained
            || !DistinctIndependentDatabase(live, independentlyRestoredPrior)
            || !DistinctIndependentDatabase(independentlyRestoredCurrent, independentlyRestoredPrior)
            || prior.DeploymentId != current.DeploymentId || prior.VolumeId != current.VolumeId
            || prior.KeyEpoch != current.KeyEpoch || prior.CatalogRevision > current.CatalogRevision
            || !DistinctProviders(liveObjects, priorObjects) || !DistinctProviders(restoredObjects, priorObjects))
            return null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(3));
        var stop = deadline.Token;
        var inventory = await InspectCertifiedAsync(live, liveObjects, independentlyRestoredCurrent,
            restoredObjects, current, pin, request, operatorConfirmedAllWritersStoppedAndProviderDrained, stop);
        if (inventory is null || !inventory.AllOrdinalsAbsent
            || inventory.Ordinals.Any(o => o.State != InventoryState.UnstagedAbsent)) return null;
        var file = request.Target.File;
        var row = await V8SequentialCommitBinding.FindAdmissionAsync(live, file, request.SaveId, stop);
        if (row is null || row.AbandonedPriorRevision != prior.CatalogRevision
            || row.AbsenceObservedCatalogRevision != current.CatalogRevision
            || !SameNullableDigest(row.AbsenceObservedReferenceSetSha256,
                Convert.FromHexString(inventory.VerifiedCurrentReferenceSetSha256)))
            return null;
        var priorReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredPrior,
            priorObjects, prior, pin, stop);
        string? priorDigest = priorReport.ReferencedCiphertextSetSha256;
        if (priorDigest is not { Length: 64 }) return null;

        var retained = await ReadReservations(live);
        var restored = await ReadReservations(independentlyRestoredCurrent);
        if (retained.Length is < 1 or > 2 || retained.Length != restored.Length
            || !retained.Any(a => a.FileId == file.FileId && a.SaveId == request.SaveId))
            return null;
        for (int i = 0; i < retained.Length; i++)
        {
            var a = retained[i];
            var b = restored.SingleOrDefault(x => x.FileId == a.FileId && x.SaveId == a.SaveId);
            if (b is null || !ValidAnchor(a, pin.UserId, current) || !ValidAnchor(b, pin.UserId, current)
                || a.ExpectedGeneration != b.ExpectedGeneration || a.ExpectedPlaintextLength != b.ExpectedPlaintextLength
                || a.ReservedCiphertextBytes != b.ReservedCiphertextBytes
                || a.AbandonedCatalogRevision != b.AbandonedCatalogRevision || a.AbandonedPriorRevision != b.AbandonedPriorRevision
                || a.AbsenceObservedCatalogRevision != b.AbsenceObservedCatalogRevision
                || !SameNullableDigest(a.ReadyCommitSha256, b.ReadyCommitSha256)
                || !SameNullableDigest(a.AbsenceObservedReferenceSetSha256, b.AbsenceObservedReferenceSetSha256)
                || !SameCreditMarker(a, b))
                return null;
        }
        long retainedBytes = retained.Sum(a => a.ReservedCiphertextBytes);
        if (inventory.StillReservedCiphertextBytes != row.ReservedCiphertextBytes
            || retainedBytes < row.ReservedCiphertextBytes) return null;
        return new(request.SaveId, prior.CatalogRevision, current.CatalogRevision, priorDigest,
            inventory.VerifiedCurrentReferenceSetSha256, retained.Length, retainedBytes, row.ReservedCiphertextBytes);

        Task<V8SequentialAdmissionRecord[]> ReadReservations(AppDbContext db) =>
            db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                .Where(a => a.DeploymentId == current.DeploymentId && a.VolumeId == current.VolumeId)
                .Take(3).ToArrayAsync(stop);
    }

    internal enum CreditResult { Recorded, AlreadyRecorded, Refused }

    /// <summary>Private stopped accounting marker for one never-bound admission.
    /// No object is removed, no historical row is removed, and default admission
    /// accounting is unchanged. A new independent post-credit restore is required
    /// before the separately bounded stopped admission operation can use it.</summary>
    internal static async Task<CreditResult> RecordAdmissionOnlyCreditAsync(
        AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects, V8ExpectedSnapshot prior,
        AppDbContext independentlyRestoredCurrent, IStorageProvider restoredObjects, V8ExpectedSnapshot current,
        V8SlotSignerPin pin, V8SequentialReservation request, bool operatorConfirmedAllWritersStoppedAndProviderDrained,
        bool operatorConfirmedBothBackupPairsRetained, CancellationToken ct = default)
    {
        var review = await ReviewAdmissionOnlyCreditAsync(live, liveObjects, independentlyRestoredPrior,
            priorObjects, prior, independentlyRestoredCurrent, restoredObjects, current, pin, request,
            operatorConfirmedAllWritersStoppedAndProviderDrained, operatorConfirmedBothBackupPairsRetained, ct);
        if (review is null) return CreditResult.Refused;
        byte[] priorDigest = Convert.FromHexString(review.VerifiedPriorReferenceSetSha256);
        byte[] currentDigest = Convert.FromHexString(review.VerifiedCurrentReferenceSetSha256);
        var file = request.Target.File;
        await using var tx = await live.Database.BeginTransactionAsync(ct);
        var authority = live.V8VolumeAuthorities.Where(v => v.DeploymentId == current.DeploymentId
            && v.VolumeId == current.VolumeId && v.OwnerId == pin.UserId && v.KeyEpoch == current.KeyEpoch
            && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == current.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return CreditResult.Refused;
        var volumeRows = live.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(a =>
            a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId);
        var rows = volumeRows.Where(a => a.FileId == file.FileId && a.SaveId == request.SaveId);
        var row = await rows.SingleOrDefaultAsync(ct);
        var copy = await V8SequentialCommitBinding.FindAdmissionAsync(independentlyRestoredCurrent, file, request.SaveId, ct);
        if (row is null || copy is null || !ValidAnchor(row, pin.UserId, current) || !ValidAnchor(copy, pin.UserId, current)
            || !IsCertified(row, current) || !IsCertified(copy, current)
            || row.ExpectedGeneration != request.PreviousGeneration || copy.ExpectedGeneration != request.PreviousGeneration
            || row.ExpectedPlaintextLength != request.Length || copy.ExpectedPlaintextLength != request.Length
            || row.ReservedCiphertextBytes != review.CandidateCiphertextBytes || copy.ReservedCiphertextBytes != row.ReservedCiphertextBytes
            || row.AbandonedPriorRevision != prior.CatalogRevision || copy.AbandonedPriorRevision != prior.CatalogRevision
            || row.AbandonedCatalogRevision != copy.AbandonedCatalogRevision
            || row.AbsenceObservedCatalogRevision != current.CatalogRevision || copy.AbsenceObservedCatalogRevision != current.CatalogRevision
            || !SameNullableDigest(row.AbsenceObservedReferenceSetSha256, currentDigest)
            || !SameNullableDigest(copy.AbsenceObservedReferenceSetSha256, currentDigest) || !SameCreditMarker(row, copy)
            || await HasOrdinalsAsync(live, row, ct) || await HasOrdinalsAsync(independentlyRestoredCurrent, copy, ct)
            || await live.Set<V8SaveOperationReceipt>().AnyAsync(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == request.SaveId, ct)
            || await volumeRows.CountAsync(ct) != review.RetainedReservations
            || await volumeRows.SumAsync(a => a.ReservedCiphertextBytes, ct) != review.RetainedCiphertextBytes
            || await volumeRows.AnyAsync(a => (a.FileId != file.FileId || a.SaveId != request.SaveId)
                && (a.AdmissionOnlyCreditCatalogRevision != null || a.AdmissionOnlyCreditPriorSetSha256 != null), ct))
            return CreditResult.Refused;
        if (row.AdmissionOnlyCreditCatalogRevision is not null || row.AdmissionOnlyCreditPriorSetSha256 is not null)
            return HasValidAdmissionOnlyCredit(row, current) && SameNullableDigest(row.AdmissionOnlyCreditPriorSetSha256, priorDigest)
                ? CreditResult.AlreadyRecorded : CreditResult.Refused;
        if (await rows.Where(a => a.AdmissionOnlyCreditCatalogRevision == null && a.AdmissionOnlyCreditPriorSetSha256 == null
                && a.AbsenceObservedCatalogRevision == current.CatalogRevision && a.ReadyCommitSha256 == null
                && a.AbandonedPriorRevision == prior.CatalogRevision && a.AbandonedCatalogRevision == row.AbandonedCatalogRevision)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.AdmissionOnlyCreditCatalogRevision, current.CatalogRevision)
                .SetProperty(a => a.AdmissionOnlyCreditPriorSetSha256, priorDigest), ct) != 1)
            return CreditResult.Refused;
        await tx.CommitAsync(ct);
        return CreditResult.Recorded;
    }

    internal static bool HasValidAdmissionOnlyCredit(V8SequentialAdmissionRecord row, V8ExpectedSnapshot expected)
        => IsCertified(row, expected) && row.AdmissionOnlyCreditCatalogRevision is long cut
            && row.AbsenceObservedCatalogRevision == cut && cut >= row.AbandonedCatalogRevision!.Value
            && cut <= expected.CatalogRevision && row.AbsenceObservedReferenceSetSha256 is { Length: 32 }
            && row.AdmissionOnlyCreditPriorSetSha256 is { Length: 32 };

    private static bool SameCreditMarker(V8SequentialAdmissionRecord first, V8SequentialAdmissionRecord second)
        => first.AdmissionOnlyCreditCatalogRevision == second.AdmissionOnlyCreditCatalogRevision
            && SameNullableDigest(first.AdmissionOnlyCreditPriorSetSha256, second.AdmissionOnlyCreditPriorSetSha256);

    internal static bool DistinctProviders(IStorageProvider first, IStorageProvider second)
        => !ReferenceEquals(first, second) && !string.IsNullOrWhiteSpace(first.RecoveryIdentity)
            && !string.IsNullOrWhiteSpace(second.RecoveryIdentity)
            && !string.Equals(first.RecoveryIdentity, second.RecoveryIdentity, StringComparison.Ordinal);

    private static Task<bool> HasOrdinalsAsync(AppDbContext db, V8SequentialAdmissionRecord row, CancellationToken ct)
        => db.Set<V8SequentialOrdinalRecord>().AsNoTracking().AnyAsync(a =>
            a.DeploymentId == row.DeploymentId && a.VolumeId == row.VolumeId && a.FileId == row.FileId
            && a.SaveId == row.SaveId, ct);

    private static bool SameNullableDigest(byte[]? first, byte[]? second)
        => first is null ? second is null : second is not null
            && CryptographicOperations.FixedTimeEquals(first, second);

    internal static async Task<bool> VerifyAbsenceObservationsAtCurrentCutAsync(AppDbContext db,
        V8ExpectedSnapshot expected, string currentReferenceSetSha256, CancellationToken ct)
    {
        byte[] digest = Convert.FromHexString(currentReferenceSetSha256);
        var observed = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(a =>
            a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId
            && a.AbsenceObservedCatalogRevision == expected.CatalogRevision)
            .Select(a => a.AbsenceObservedReferenceSetSha256).Take(4).ToArrayAsync(ct);
        return observed.Length <= 3 && observed.All(x => SameNullableDigest(x, digest));
    }

    // A list or existence observation alone is not sufficient; attempt the
    // exact read as well. A zero-capacity sink cannot consume a present body.
    // Provider errors or nonempty bodies never become an absence certificate.
    internal static async Task<bool> ObserveAbsentAsync(IStorageProvider storage, string key, CancellationToken ct)
    {
        if (await storage.ExistsAsync(key, ct)) return false;
        using var noBody = new MemoryStream(Array.Empty<byte>(), writable: true);
        try { return !await storage.CopyToAsync(key, noBody, ct); }
        catch (NotSupportedException) { return false; }
    }

    internal static async Task<bool> VerifySequentialStateAsync(AppDbContext db, V8ExpectedSnapshot expected,
        string owner, IReadOnlyList<V8SaveOperationReceipt> receipts, CancellationToken ct,
        V8OfflineNamedInitialRecoveryInspection.Proposal? prospectiveNamedInitial = null, V8SlotSignerPin? pin = null,
        IStorageProvider? source = null)
    {
        // One stopped admission-only credit tombstone OR the exact bounded
        // named lineage. These allowances cannot be combined.
        var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
            .OrderBy(a => a.ExpectedGeneration).Take(V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions + 1).ToListAsync(ct);
        if (rows.Count > V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions) return false;
        if (prospectiveNamedInitial is not null)
        {
            var request = prospectiveNamedInitial.Request;
            var candidate = rows.SingleOrDefault(r => r.FileId == request.Target.File.FileId && r.SaveId == request.SaveId);
            if (pin is null || pin.UserId != owner || candidate is null
                || !await V8OfflineNamedInitialRecoveryInspection.MatchesUnstagedAsync(db, candidate, expected, pin, request, ct))
                return false;
            // Ephemeral only: the original database row, quota, and ordinary verifier stay unchanged.
            rows.Remove(candidate);
        }
        int credits = 0, namedTerminals = 0;
        foreach (var row in rows)
        {
            if (row.NamedInitialAbandonedInventorySha256 is not null)
            {
                if (++namedTerminals > 1 || source is null || pin is null || pin.UserId != owner
                    || await V8OfflineNamedInitialRecoveryInspection.VerifyTerminalAsync(db, row, expected, pin, ct) is not { } terminal
                    || !await V8OfflineNamedInitialRecoveryInspection.VerifyAbsentAsync(source, terminal, ct))
                    return false;
                continue;
            }
            if (!ValidAnchor(row, owner, expected, allowExtendedCompleted: true)) return false;
            if (row.AbsenceObservedCatalogRevision is not null || row.AbsenceObservedReferenceSetSha256 is not null)
            {
                if (!IsCertified(row, expected) || row.AbsenceObservedCatalogRevision is not long observed
                    || observed < row.AbandonedCatalogRevision!.Value || observed > expected.CatalogRevision
                    || row.AbsenceObservedReferenceSetSha256 is not { Length: 32 }
                    || await HasOrdinalsAsync(db, row, ct)) return false;
            }
            if (row.AdmissionOnlyCreditCatalogRevision is not null || row.AdmissionOnlyCreditPriorSetSha256 is not null)
            {
                if (!HasValidAdmissionOnlyCredit(row, expected) || ++credits > 1
                    || await HasOrdinalsAsync(db, row, ct)) return false;
            }
            var receipt = receipts.SingleOrDefault(r => r.FileId == row.FileId && r.SaveId == row.SaveId);
            if (row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null)
            {
                if (!IsCertified(row, expected) || receipt is not null) return false;
            }
            else if (row.ReadyCommitSha256 is not { Length: 32 } || receipt is null
                || receipt.OwnerId != row.OwnerId || receipt.KeyEpoch != row.KeyEpoch
                || receipt.ExpectedGeneration != row.ExpectedGeneration
                || receipt.CompletedGeneration != row.ExpectedGeneration + 1)
                return false;
        }
        // The one named-terminal marker remains in the durable charged row set.
        // A stopped pair can validate it alongside only exact completed named roots.
        if (namedTerminals != 0)
        {
            if (credits != 0) return false;
            var completed = rows.Where(r => r.NamedInitialAbandonedInventorySha256 is null).ToArray();
            return await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(db,
                new(expected.DeploymentId, expected.VolumeId, Guid.Empty, expected.KeyEpoch), owner, completed, ct);
        }
        // The streamed-root allowance groups complete signed lineages by
        // exact file, rather than conflating different roots' G1/G2 rows.
        // No admission-only credit or unrelated sequential lineage can mix.
        if (rows.Any(r => r.InitialAuthenticatedName is not null))
            return credits == 0 && await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(db,
                new(expected.DeploymentId, expected.VolumeId, Guid.Empty, expected.KeyEpoch), owner, rows, ct);
        if (credits != 0) return rows.Count <= 3 && rows.Count - credits <= 2;
        if (rows.Count <= 2) return true;
        if (rows.All(r => r.ExpectedGeneration == 1) && rows.Select(r => r.FileId).Distinct().Count() == rows.Count)
            return await V8SequentialNamedLineage.VerifyCompletedInitialRootAnchorsAsync(db,
                new(expected.DeploymentId, expected.VolumeId, Guid.Empty, expected.KeyEpoch), owner, rows, ct);
        if (rows.Count >= V8SequentialNamedLineage.MaxNamedContentGeneration) return false;
        Guid file = rows[0].FileId;
        if (rows.Where((a, index) => a.FileId != file || a.ExpectedGeneration != index + 1L).Any()
            || rows.Sum(a => a.ReservedCiphertextBytes) > V8SequentialStagingService.MaxReservedBytesPerVolume
            || rows.Take(rows.Count - 1).Any(a => a.AbandonedCatalogRevision is not null || a.AbandonedPriorRevision is not null))
            return false;
        long generation = rows[^1].AbandonedCatalogRevision is null ? rows.Count + 1L : rows.Count;
        var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId && r.FileId == file
            && r.KeyEpoch == expected.KeyEpoch && r.Generation == generation, ct);
        // The full signed lineage and descriptor body are verified by the paired verifier.
        return current is not null && V8SequentialMarker.IsNamed(current.ObjectManifest);
    }

    private static bool IsCertified(V8SequentialAdmissionRecord row, V8ExpectedSnapshot expected)
        => row.ReadyCommitSha256 is null && row.AbandonedCatalogRevision is long cut
            && row.AbandonedPriorRevision is long prior && prior >= 0 && prior <= cut && cut <= expected.CatalogRevision;

    private static bool ValidAnchor(V8SequentialAdmissionRecord row, string owner, V8ExpectedSnapshot expected,
        bool allowExtendedCompleted = false)
    {
        // A signed paired restore may verify a completed larger admission. The
        // offline abandonment/absence/credit workflows keep their old limits;
        // this does not authorize credit or abandonment for extended geometry.
        long maxLength = allowExtendedCompleted && row is { ReadyCommitSha256.Length: 32,
            AbandonedCatalogRevision: null, AbandonedPriorRevision: null, AbsenceObservedCatalogRevision: null,
            AbsenceObservedReferenceSetSha256: null, AdmissionOnlyCreditCatalogRevision: null, AdmissionOnlyCreditPriorSetSha256: null }
            ? V8SequentialSavePreparation.MaxSupportedPlainLength : V8SequentialSavePreparation.MaxPlainLength;
        if (row.InitialCommittedCompact is not null && row.InitialAuthenticatedName is null) return false;
        if (row.InitialAuthenticatedName is not null && (!allowExtendedCompleted || row.ExpectedGeneration != 0
            || row.ReadyCommitSha256 is not { Length: 32 } || row.AbandonedCatalogRevision is not null
            || row.AbsenceObservedCatalogRevision is not null || row.AdmissionOnlyCreditCatalogRevision is not null
            || V8SequentialInitialNameBinding.Decode(row.InitialAuthenticatedName) is not { } name
            || !new V8SequentialReservation(new(new(row.DeploymentId, row.VolumeId, row.FileId, row.KeyEpoch), 1),
                row.SaveId, row.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit, name).HasValidInitialNameShape)) return false;
        if (row.FormatVersion != 1 || row.FileId == Guid.Empty || row.SaveId == Guid.Empty || row.OwnerId != owner
            || row.KeyEpoch != expected.KeyEpoch || row.ExpectedGeneration is < 0 or long.MaxValue
            || row.ExpectedPlaintextLength < 0 || row.ExpectedPlaintextLength > maxLength) return false;
        int chunk = V8SequentialSavePreparation.PlainChunkLimit;
        long count = Math.Max(1L, (row.ExpectedPlaintextLength + chunk - 1) / chunk);
        return row.ReservedCiphertextBytes == row.ExpectedPlaintextLength + count * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;
    }

    internal static bool DistinctIndependentDatabase(AppDbContext live, AppDbContext prior)
    {
        if (live.Database.ProviderName != prior.Database.ProviderName) return false;
        var a = live.Database.GetDbConnection();
        var b = prior.Database.GetDbConnection();
        if (ReferenceEquals(a, b)) return false;
        if (live.Database.IsSqlite())
        {
            if (!Path.IsPathFullyQualified(a.DataSource) || !Path.IsPathFullyQualified(b.DataSource)) return false;
            var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            return !comparer.Equals(Path.GetFullPath(a.DataSource), Path.GetFullPath(b.DataSource))
                && File.Exists(a.DataSource) && File.Exists(b.DataSource)
                && new FileInfo(a.DataSource).LinkTarget is null && new FileInfo(b.DataSource).LinkTarget is null;
        }
        return live.Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL"
            && !string.IsNullOrWhiteSpace(a.Database) && !string.IsNullOrWhiteSpace(b.Database)
            && !string.Equals(a.Database, b.Database, StringComparison.Ordinal);
    }
}
