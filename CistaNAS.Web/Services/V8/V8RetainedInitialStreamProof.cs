using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// A compact exact signed historical G1 descriptor is frozen before the G2
// admission may advance the canonical pointer. Ordinals already exist in the
// durable initial admission and are reconstructed, not duplicated in JSON.
internal static class V8RetainedInitialStreamProof
{
    private const int MaxCompactBytes = 128 * 1024;

    internal static IQueryable<V8SequentialAdmissionRecord> InitialRows(AppDbContext db, V8FileDekContext file)
        => db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && (r.InitialAuthenticatedName != null || r.ExpectedGeneration == 0
                && db.Set<V8FileDescriptorRecord>().Any(f => f.DeploymentId == r.DeploymentId && f.VolumeId == r.VolumeId
                    && f.FileId == r.FileId && f.InitialNameSaveId == r.SaveId && f.InitialNameGeneration == 1)));

    internal static Task<bool> ExistsAsync(AppDbContext db, V8FileDekContext file, CancellationToken ct)
        => InitialRows(db, file).AnyAsync(ct);

    // Only the explicit streamed-root policy may coexist with other completed
    // streamed roots. A pending admission, unmatched receipt, unrelated legacy
    // lineage or unauthenticated canonical descriptor denies every new start.
    internal static async Task<bool> VerifyCompletedStreamedRootsAsync(AppDbContext db,
        V8FileDekContext volume, string owner, IReadOnlyList<V8SequentialAdmissionRecord> rows, CancellationToken ct)
    {
        if (rows.Count == 0) return true;
        if (rows.Count > V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions
            || rows.Select(r => r.FileId).Distinct().Count() > V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots
            || rows.Any(r => r.FormatVersion != 1 || r.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
                || r.ReservedCiphertextBytes != CistaNAS.Shared.Crypto.E2eeCrypto.ComputeEncryptedLength(
                    r.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit))
            || rows.Sum(r => r.ReservedCiphertextBytes) > V8SequentialWriteLimits.MaxSupportedRetainedCiphertextBytes)
            return false;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, volume.DeploymentId, owner, ct);
        if (card is null) return false;
        var pin = new V8SlotSignerPin(owner, card.Fingerprint);
        int terminalCount = 0;
        foreach (var grouped in rows.GroupBy(r => r.FileId))
        {
            var file = new V8FileDekContext(volume.DeploymentId, volume.VolumeId, grouped.Key, volume.KeyEpoch);
            var ordered = grouped.OrderBy(r => r.ExpectedGeneration).ToArray();
            if (ordered.Length == 1 && ordered[0].NamedInitialAbandonedInventorySha256 is not null)
            {
                if (++terminalCount != 1 || ordered[0].OwnerId != owner || ordered[0].KeyEpoch != volume.KeyEpoch
                    || ordered[0].DeploymentId != volume.DeploymentId || ordered[0].VolumeId != volume.VolumeId
                    || !await V8OfflineNamedInitialRecoveryInspection.IsVerifiedRuntimeTerminalAsync(db, ordered[0], ct))
                    return false;
                // This group is a durable charged tombstone, not a completed
                // file or a free root. All callers still count its ID and bytes.
                continue;
            }
            if (ordered.Length is < 1 or > 2 || ordered[0].ExpectedGeneration != 0
                || ordered[0].InitialAuthenticatedName is null
                || ordered.Length == 1 && ordered[0].InitialCommittedCompact is not null
                || ordered.Length == 2 && (ordered[1].ExpectedGeneration != 1 || ordered[1].InitialAuthenticatedName is not null
                    || ordered[1].InitialCommittedCompact is not null || ordered[0].InitialCommittedCompact is not { Length: > 0 and <= MaxCompactBytes })
                || ordered.Any(r => r.DeploymentId != volume.DeploymentId || r.VolumeId != volume.VolumeId
                    || r.FileId == Guid.Empty || r.OwnerId != owner || r.KeyEpoch != volume.KeyEpoch
                    || r.ReadyCommitSha256 is not { Length: 32 } || r.AbandonedCatalogRevision is not null
                    || r.AbandonedPriorRevision is not null || r.AbsenceObservedCatalogRevision is not null
                    || r.AbsenceObservedReferenceSetSha256 is not null || r.AdmissionOnlyCreditCatalogRevision is not null
                    || r.AdmissionOnlyCreditPriorSetSha256 is not null)) return false;
            var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.KeyEpoch == file.KeyEpoch, ct);
            if (current is null || (ordered.Length == 1 ? current.Generation != 1 : current.Generation < 2)) return false;
            var scope = new V8PinnedReadScope(file, current.Generation);
            if (current.Generation <= 2)
            {
                if (current.Generation == 1 ? !V8SequentialMarker.IsNamedInitial(current.ObjectManifest)
                    : !V8SequentialMarker.IsNamedContinuation(current.ObjectManifest)) return false;
                Guid latestSave = ordered[^1].SaveId;
                var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
                    r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                    && r.SaveId == latestSave, ct);
                if (receipt is null || await V8SequentialCommittedReadService.ValidateCommittedAsync(db, current, receipt, scope,
                    pin, card, ct, allowNamed: true, allowTerminalUnlink: true) is null) return false;
            }
            else if (!V8DeltaMarker.HasRetainedInitial(current.ObjectManifest)
                || await V8DeltaCommittedStore.ValidateCommittedAsync(db, current, scope, pin, ct,
                    allowTerminalUnlinkedForPair: true) is null) return false;
        }
        return true;
    }

    internal static async Task PreserveAsync(AppDbContext db, V8SequentialCommitIntent exact, CancellationToken ct)
    {
        var request = exact.Reservation;
        if (db.Database.CurrentTransaction is null || request.InitialName is null || request.Target.ContentGeneration != 1)
            throw new InvalidDataException("Preserve the exact initial stream under the authority transaction.");
        byte[] compact = JsonSerializer.SerializeToUtf8Bytes(V8SequentialCompactFinal.From(exact));
        if (compact.Length > MaxCompactBytes) throw new InvalidDataException("The historical compact proof is too large.");
        var source = InitialRows(db, request.Target.File).Where(r => r.SaveId == request.SaveId);
        var row = await source.SingleOrDefaultAsync(ct);
        if (row is null || !V8SequentialCommitBinding.Matches(row, request, exact.OwnerProof.OwnerId,
                V8SequentialCommitBinding.Digest(exact))) throw new InvalidDataException("The historical initial anchor differs.");
        if (row.InitialCommittedCompact is not null)
        {
            if (!row.InitialCommittedCompact.AsSpan().SequenceEqual(compact))
                throw new InvalidDataException("The historical initial compact proof is immutable.");
            return;
        }
        if (await source.Where(r => r.InitialCommittedCompact == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.InitialCommittedCompact, compact), ct) != 1)
            throw new InvalidDataException("The historical initial proof could not be preserved exactly.");
    }

    internal static async Task<bool> VerifyIfExistsAsync(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, string owner, CancellationToken ct)
    {
        if (!await ExistsAsync(db, file, ct)) return true; // unchanged ordinary G1 lineage
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, owner, ct);
        return card is not null && await ReadAsync(db, file, initial, new(owner, card.Fingerprint), card, ct) is not null;
    }

    internal sealed record OverlayAnchor(byte[]? Receipt)
    {
        internal bool IsOverlay => Receipt is not null;
    }

    internal static async Task<OverlayAnchor?> ReadOverlayAnchorAsync(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, V8SlotSignerPin pin, V8ContactIdentityCard card, CancellationToken ct)
    {
        var rows = await InitialRows(db, file).Take(2).ToArrayAsync(ct);
        if (rows.Length > 1) return null;
        bool exists = await V8InitialOverlayStore.Drafts(db, file.DeploymentId, file.VolumeId)
            .AnyAsync(r => r.FileId == file.FileId, ct);
        // The canonical G1 admission's explicit draft ID and retained draft
        // row must agree. Historical ordinary known-length streams keep their domain.
        if (rows.Length == 0 || rows[0].InitialOverlayDraftId is null)
            return exists ? null : new(null);
        if (!exists || await ReadAsync(db, file, initial, pin, card, ct) is null) return null;
        var row = rows[0];
        var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == row.SaveId, ct);
        return receipt?.IntentSha256 is { Length: 32 } digest ? new(digest.ToArray()) : null;
    }

    internal static async Task<V8SequentialCommitIntent?> ReadAsync(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, V8SlotSignerPin pin, V8ContactIdentityCard card, CancellationToken ct)
    {
        var rows = await InitialRows(db, file).Take(2).ToArrayAsync(ct);
        if (rows.Length != 1 || rows[0] is not { InitialCommittedCompact: { Length: > 0 and <= MaxCompactBytes } bytes,
            ReadyCommitSha256: { Length: 32 } ready } row || initial.Generation != 1 || initial.SaveId != row.SaveId) return null;
        V8SequentialCompactFinal? compact;
        try { compact = JsonSerializer.Deserialize<V8SequentialCompactFinal>(bytes); }
        catch (JsonException) { return null; }
        if (compact is not { Reservation: { InitialName: { } name } request, IntentSha256.Length: 32 }
            || !JsonSerializer.SerializeToUtf8Bytes(compact).AsSpan().SequenceEqual(bytes)
            || request.Target != new V8PinnedReadScope(file, 1) || request.SaveId != row.SaveId || !request.HasValidInitialNameShape
            || !V8SequentialCommitBinding.Matches(row, request, pin.UserId, ready)
            || !CryptographicOperations.FixedTimeEquals(ready, compact.IntentSha256)
            || !V8NamespaceRecords.Verify(name.Mutation, pin, card, name)
            || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(name))) return null;
        var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == row.SaveId, ct);
        var binding = await V8InitialOverlayPublication.BindAsync(db, request, pin,
            V8SequentialNamedLineage.BindReceipt(ready, initial), row.InitialOverlayDraftId, completed: true, ct);
        if (binding is null || !V8SequentialCommitBinding.Matches(receipt, request, pin.UserId, binding.Digest)) return null;
        var count = (int)Math.Max(1L, (request.Length + request.PlainChunkBytes - 1) / request.PlainChunkBytes);
        if (count > V8SequentialSavePreparation.MaxSupportedObjects) return null;
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == row.SaveId).OrderBy(r => r.Ordinal).Take(count + 1).ToArrayAsync(ct);
        if (ordinals.Length != count || ordinals.Any(r => r.CiphertextSha256 is not { Length: 32 })) return null;
        V8SequentialCommitIntent exact;
        try
        {
            exact = V8SequentialCommitBinding.Snapshot(new(request, compact.Dek, compact.EncryptedMetadata, compact.OwnerProof,
                ordinals.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray()));
        }
        catch (InvalidDataException) { return null; }
        return CryptographicOperations.FixedTimeEquals(ready, V8SequentialCommitBinding.Digest(exact))
            && V8ConferredFileVerification.VerifyMetadata(request.Target, pin, card, exact.OwnerProof, exact.EncryptedMetadata) is not null
            ? exact : null;
    }
}
