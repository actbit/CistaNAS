using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Overlay, exact draft and signed admission termination in an externally quiesced private volume.
/// Only the explicitly selected unpublished reservation may exist; no receipt. No publication,
/// deletion, credit, or automatic expiry. Keep source and prior pair retained.</summary>
internal static class V8OfflineOverlayAbandonment
{
    internal enum Result { Certified, AlreadyCertified, Refused }
    internal sealed record Proposal(Guid FileId, Guid SaveId, Guid BaselineSaveId, long Generation,
        string InventorySha256, string ReferenceSetSha256, string? DraftInventorySha256 = null, string? AdmissionInventorySha256 = null);

    // Stable sorted fixed-coordinate inventory, including every charged row.
    // No provider list, expiry, or plaintext is sufficient to establish it.
    internal static string InventoryDigest(IEnumerable<V8DeltaOverlayPageRecord> rows)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("CistaNAS/v8/overlay-abandonment/1\n"u8);
        foreach (var r in rows.OrderBy(r => r.CandidateId))
        {
            hash.AppendData(Encoding.UTF8.GetBytes(FormattableString.Invariant(
                $"{r.DeploymentId:N}/{r.VolumeId:N}/{r.FileId:N}/{r.KeyEpoch}/{r.ExpectedGeneration}/{r.SaveId:N}/{r.BaselineSaveId:N}/{r.CandidateId:N}/{r.Ordinal}/{r.CiphertextLength}/{r.FormatVersion}/{r.OwnerFingerprint.ToUpperInvariant()}/{Convert.ToHexString(r.CiphertextSha256)}\n")));
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    internal static bool EmptyMarker(V8DeltaOverlayPageRecord r) => r.AbandonedCatalogRevision is null
        && r.AbandonedInventorySha256 is null && r.AbandonedReferenceSetSha256 is null;

    internal static bool VerifyGroup(V8DeltaOverlayPageRecord[] rows, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, IReadOnlyList<V8SaveOperationReceipt> receipts, Proposal? proposal)
    {
        if (rows.Length is < 1 or > V8DeltaOverlayPage.MaxRetainedCandidates) return false;
        var a = rows[0];
        if (rows.Any(r => r.Completed || !V8DeltaCommittedStore.ValidOverlayRow(r)
            || r.DeploymentId != expected.DeploymentId || r.VolumeId != expected.VolumeId
            || r.KeyEpoch != expected.KeyEpoch || r.FileId != a.FileId || r.SaveId != a.SaveId
            || r.BaselineSaveId != a.BaselineSaveId || r.ExpectedGeneration != a.ExpectedGeneration
            || r.OwnerId != pin.UserId || !string.Equals(r.OwnerFingerprint, pin.Fingerprint, StringComparison.OrdinalIgnoreCase))
            || receipts.Any(r => r.FileId == a.FileId && r.SaveId == a.SaveId)
            || !receipts.Any(r => r.FileId == a.FileId && r.SaveId == a.BaselineSaveId
                && r.CompletedGeneration == a.ExpectedGeneration && r.OwnerId == pin.UserId && r.KeyEpoch == expected.KeyEpoch))
            return false;
        string digest = InventoryDigest(rows);
        if (proposal is not null && proposal.FileId == a.FileId && proposal.SaveId == a.SaveId)
            return proposal.BaselineSaveId == a.BaselineSaveId && proposal.Generation == a.ExpectedGeneration
                && proposal.InventorySha256 == digest && rows.All(EmptyMarker)
                && expected.CatalogRevision >= a.ExpectedGeneration
                && !receipts.Any(r => r.FileId == a.FileId && r.CompletedGeneration > a.ExpectedGeneration);
        if (a.AbandonedCatalogRevision is not long cut || cut < a.ExpectedGeneration || cut > expected.CatalogRevision
            || a.AbandonedInventorySha256 is not { Length: 32 } || a.AbandonedReferenceSetSha256 is not { Length: 32 }
            || Convert.ToHexString(a.AbandonedInventorySha256) != digest) return false;
        return rows.All(r => r.AbandonedCatalogRevision == cut
            && r.AbandonedInventorySha256 is { Length: 32 } inventory
            && r.AbandonedReferenceSetSha256 is { Length: 32 } reference
            && CryptographicOperations.FixedTimeEquals(inventory, a.AbandonedInventorySha256)
            && CryptographicOperations.FixedTimeEquals(reference, a.AbandonedReferenceSetSha256));
    }

    private static bool SameDigest(byte[]? a, byte[]? b) => a is null ? b is null : b is not null
        && CryptographicOperations.FixedTimeEquals(a, b);

    internal static async Task<Result> CertifyAsync(AppDbContext live, IStorageProvider liveObjects,
        AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, V8PinnedReadScope next, Guid baselineSave, Guid save, string exactInventorySha256,
        bool allWritersStoppedAndProviderDrained, CancellationToken ct = default, V8PairVerificationBudget? budget = null,
        string? exactDraftInventorySha256 = null, string? exactAdmissionInventorySha256 = null)
    {
        var f = next.File;
        if (!allWritersStoppedAndProviderDrained || f.DeploymentId != expected.DeploymentId
            || f.VolumeId != expected.VolumeId || f.KeyEpoch != expected.KeyEpoch
            || f.FileId == Guid.Empty || save == Guid.Empty || baselineSave == Guid.Empty || save == baselineSave
            || next.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration || live.ChangeTracker.HasChanges()
            || independentlyRestoredPrior.ChangeTracker.HasChanges() || live.Database.CurrentTransaction is not null
            || independentlyRestoredPrior.Database.CurrentTransaction is not null || System.Transactions.Transaction.Current is not null
            || !V8OfflineSequentialAbandonment.DistinctIndependentDatabase(live, independentlyRestoredPrior)
            || !V8OfflineSequentialAbandonment.DistinctProviders(liveObjects, priorObjects))
            return Result.Refused;

        var query = live.Set<V8DeltaOverlayPageRecord>().Where(r => r.DeploymentId == f.DeploymentId
            && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save);
        var rows = await query.AsNoTracking().Take(V8DeltaOverlayPage.MaxRetainedCandidates + 1).ToArrayAsync(ct);
        var drafts = V8DeltaCommittedStore.RetainedDrafts(live, f);
        var draftQuery = drafts.Where(r => r.SaveId == save);
        var draft = await draftQuery.AsNoTracking().SingleOrDefaultAsync(ct);
        var admissions = V8DeltaCommittedStore.RetainedAdmissions(live, f);
        var admissionQuery = admissions.Where(r => r.SaveId == save);
        var admission = await admissionQuery.AsNoTracking().SingleOrDefaultAsync(ct);
        if (exactDraftInventorySha256 is not null && exactAdmissionInventorySha256 is not null
            || (draft is null) != (exactDraftInventorySha256 is null)
            || (admission is null) != (exactAdmissionInventorySha256 is null)
            || admission is { Committed: true }
            || draft is null && admission is null && rows.Length == 0)
            return Result.Refused;
        var admittedInventory = admission is null ? null : await V8OfflineAdmissionAbandonment.LoadAsync(live, admission, rows, ct);
        if (admittedInventory is not null && (admission!.ExpectedGeneration != next.ContentGeneration - 1
            || admission.BaselineSaveId != baselineSave || admission.IntentSha256 is not { Length: 32 }
            || V8OfflineAdmissionAbandonment.Digest(admittedInventory) != exactAdmissionInventorySha256))
            return Result.Refused;
        var inventory = draft is null ? null : await V8OfflineDraftAbandonment.LoadAsync(live, draft, rows, ct);
        if (rows.Length > V8DeltaOverlayPage.MaxRetainedCandidates
            || rows.Any(r => !V8DeltaCommittedStore.ValidOverlayRow(r) || r.Completed
                || r.BaselineSaveId != baselineSave || r.ExpectedGeneration != next.ContentGeneration - 1)
            || InventoryDigest(rows) != exactInventorySha256
            || inventory is not null && (draft!.PlanSha256 is not { Length: 32 }
                || draft.ExpectedGeneration != next.ContentGeneration - 1 || draft.BaselineSaveId != baselineSave
                || V8OfflineDraftAbandonment.Digest(inventory) != exactDraftInventorySha256)) return Result.Refused;
        // Same-cut prior: this cell intentionally does not certify a pending overlay
        // after other namespace commits, or a partially published/admitted save.
        var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredPrior,
            priorObjects, expected, pin, ct, budget);
        if (prior.ReferencedCiphertextSetSha256 is not { Length: 64 } reference) return Result.Refused;
        var priorReceipt = await independentlyRestoredPrior.Set<V8SaveOperationReceipt>().AsNoTracking()
            .SingleOrDefaultAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
                && r.FileId == f.FileId && r.SaveId == baselineSave && r.CompletedGeneration == next.ContentGeneration - 1, ct);
        var priorDescriptor = await independentlyRestoredPrior.Set<V8FileDescriptorRecord>().AsNoTracking()
            .SingleOrDefaultAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
                && r.FileId == f.FileId && r.KeyEpoch == f.KeyEpoch && r.Generation == next.ContentGeneration - 1, ct);
        if (priorReceipt is null || priorDescriptor is null || priorReceipt.OwnerId != pin.UserId
            || priorReceipt.KeyEpoch != f.KeyEpoch || priorReceipt.IntentSha256 is not { Length: 32 })
            return Result.Refused;
        var proposed = new Proposal(f.FileId, save, baselineSave, next.ContentGeneration - 1, exactInventorySha256, reference, exactDraftInventorySha256, exactAdmissionInventorySha256);
        bool terminal = rows.Any(r => !EmptyMarker(r)) || draft is not null && !V8OfflineDraftAbandonment.EmptyMarker(draft)
            || admission is not null && !V8OfflineAdmissionAbandonment.EmptyMarker(admission);
        // Verify actual source canonical bytes too, using a strictly scoped prospective
        // check (not a backup/copy certificate). Normal verifier never ignores pending rows.
        var source = terminal
            ? await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(live, liveObjects, expected, pin, ct, budget)
            : await V8PairedSnapshotVerifier.VerifyProspectiveOverlayAbandonmentAsync(live, liveObjects, expected, pin, proposed, ct, budget);
        if (source != prior) return Result.Refused;

        await using var tx = await live.Database.BeginTransactionAsync(ct);
        if (await live.V8VolumeAuthorities.Where(v => v.DeploymentId == f.DeploymentId && v.VolumeId == f.VolumeId
            && v.OwnerId == pin.UserId && v.KeyEpoch == f.KeyEpoch && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision == expected.CatalogRevision)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return Result.Refused;
        var reread = await query.AsNoTracking().Take(V8DeltaOverlayPage.MaxRetainedCandidates + 1).ToArrayAsync(ct);
        var receipts = await live.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.DeploymentId == f.DeploymentId
            && r.VolumeId == f.VolumeId && r.FileId == f.FileId).Take(V8PairedSnapshotVerifier.MaxReceipts + 1).ToArrayAsync(ct);
        var liveReceipt = receipts.SingleOrDefault(r => r.SaveId == baselineSave);
        var liveDescriptor = await live.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId
            && r.KeyEpoch == f.KeyEpoch && r.Generation == next.ContentGeneration - 1, ct);
        var rereadDraft = await draftQuery.AsNoTracking().SingleOrDefaultAsync(ct);
        var rereadInventory = rereadDraft is null ? null : await V8OfflineDraftAbandonment.LoadAsync(live, rereadDraft, reread, ct);
        var rereadAdmission = await admissionQuery.AsNoTracking().SingleOrDefaultAsync(ct);
        var rereadAdmittedInventory = rereadAdmission is null ? null : await V8OfflineAdmissionAbandonment.LoadAsync(live, rereadAdmission, reread, ct);
        if (liveReceipt is null || liveDescriptor is null
            || !SameDigest(liveReceipt.IntentSha256, priorReceipt.IntentSha256)
            || liveDescriptor.DekFormat != priorDescriptor.DekFormat
            || !SameDigest(liveDescriptor.EncodedDek, priorDescriptor.EncodedDek)
            || !SameDigest(liveDescriptor.EncryptedMetadata, priorDescriptor.EncryptedMetadata)
            || !SameDigest(liveDescriptor.ObjectManifest, priorDescriptor.ObjectManifest)
            || !SameDigest(liveDescriptor.OwnerProofSignature, priorDescriptor.OwnerProofSignature)
            || liveDescriptor.InitialNameSaveId != priorDescriptor.InitialNameSaveId
            || liveDescriptor.InitialNameGeneration != priorDescriptor.InitialNameGeneration
            || !SameDigest(liveDescriptor.InitialNameSha256, priorDescriptor.InitialNameSha256)
            || reread.Length != rows.Length || receipts.Length > V8PairedSnapshotVerifier.MaxReceipts
            || reread.Length > 0 && !VerifyGroup(reread, expected, pin, receipts, terminal ? null : proposed)
            || (rereadInventory is null) != (inventory is null)
            || rereadInventory is not null && (!await V8OfflineDraftAbandonment.VerifyAsync(live, rereadInventory, expected, pin, receipts, terminal ? null : proposed, ct)
                || V8OfflineDraftAbandonment.Digest(rereadInventory) != exactDraftInventorySha256)
            || (rereadAdmittedInventory is null) != (admittedInventory is null)
            || rereadAdmittedInventory is not null && (!await V8OfflineAdmissionAbandonment.VerifyAsync(live, rereadAdmittedInventory, expected, pin, receipts, terminal ? null : proposed, ct)
                || V8OfflineAdmissionAbandonment.Digest(rereadAdmittedInventory) != exactAdmissionInventorySha256)
            || InventoryDigest(reread) != exactInventorySha256
            || await V8RootUnlinkVisibility.ExistsAsync(live, f, ct)
            || await live.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save, ct)
            || await live.Set<V8UploadAdmissionRecord>().AnyAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save, ct)
            || await drafts.AnyAsync(r => r.SaveId != save && r.AbandonedCatalogRevision == null, ct)
            || await admissions.AnyAsync(r => r.SaveId != save && !r.Committed && r.AbandonedCatalogRevision == null, ct))
            return Result.Refused;
        if (terminal)
            return reread.All(r => r.AbandonedCatalogRevision == expected.CatalogRevision
                && Convert.ToHexString(r.AbandonedReferenceSetSha256!) == reference)
                && (rereadDraft is null || rereadDraft.AbandonedCatalogRevision == expected.CatalogRevision
                    && Convert.ToHexString(rereadDraft.AbandonedReferenceSetSha256!) == reference)
                && (rereadAdmission is null || rereadAdmission.AbandonedCatalogRevision == expected.CatalogRevision
                    && Convert.ToHexString(rereadAdmission.AbandonedReferenceSetSha256!) == reference)
                ? Result.AlreadyCertified : Result.Refused;
        int changed = await query.Where(r => !r.Completed && r.AbandonedCatalogRevision == null
                && r.AbandonedInventorySha256 == null && r.AbandonedReferenceSetSha256 == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.AbandonedCatalogRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbandonedInventorySha256, Convert.FromHexString(exactInventorySha256))
                .SetProperty(r => r.AbandonedReferenceSetSha256, Convert.FromHexString(reference)), ct);
        if (changed != rows.Length) return Result.Refused;
        if (rereadDraft is not null && await draftQuery.Where(r => r.AbandonedCatalogRevision == null
                && r.AbandonedInventorySha256 == null && r.AbandonedReferenceSetSha256 == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.AbandonedCatalogRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbandonedInventorySha256, Convert.FromHexString(exactDraftInventorySha256!))
                .SetProperty(r => r.AbandonedReferenceSetSha256, Convert.FromHexString(reference)), ct) != 1)
            return Result.Refused;
        if (rereadAdmission is not null && await admissionQuery.Where(r => !r.Committed && r.AbandonedCatalogRevision == null
                && r.AbandonedInventorySha256 == null && r.AbandonedReferenceSetSha256 == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.AbandonedCatalogRevision, expected.CatalogRevision)
                .SetProperty(r => r.AbandonedInventorySha256, Convert.FromHexString(exactAdmissionInventorySha256!))
                .SetProperty(r => r.AbandonedReferenceSetSha256, Convert.FromHexString(reference)), ct) != 1)
            return Result.Refused;
        await tx.CommitAsync(ct);
        return Result.Certified;
    }
}
