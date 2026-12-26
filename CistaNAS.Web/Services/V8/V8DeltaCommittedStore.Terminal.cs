using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed partial class V8DeltaCommittedStore
{
    // A terminal admission never contributes to the committed lineage. Recover
    // precisely its authenticated predecessor, including older G3+ steps of
    // a fully verified current chain, without retaining all historical manifests.
    internal static async Task<bool> VerifyUnpublishedAdmissionAsync(AppDbContext db, V8DeltaAdmissionRecord a,
        V8DeltaChunkRecord[] rows, V8SlotSignerPin pin, CancellationToken ct)
    {
        try
        {
            var file = new V8FileDekContext(a.DeploymentId, a.VolumeId, a.FileId, a.KeyEpoch);
            var target = new V8PinnedReadScope(file, a.ExpectedGeneration + 1);
            if (a.Committed || a.FormatVersion != 1 || a.OwnerId != pin.UserId
                || a.PlaintextLength is < 0 or > V8DeltaSavePreparation.MaxSupportedLength
                || rows.Length != V8DeltaSavePreparation.ChunkCount(a.PlaintextLength)
                || await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r => r.DeploymentId == file.DeploymentId
                    && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == a.SaveId, ct)) return false;
            var canonical = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch, ct);
            if (canonical is null || canonical.Generation < a.ExpectedGeneration
                || !V8InitialNameLineage.TryRead(canonical, out var initial) || initial is null) return false;
            var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, pin.UserId, ct);
            if (card is null || !V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, pin.UserId, pin.Fingerprint, out _)) return false;
            var exact = Snapshot(new(target, a.SaveId, a.BaselineSaveId, a.PlaintextLength, a.ChunkBytes,
                new(a.DekFormat, file.DeploymentId, file.VolumeId, file.FileId, file.KeyEpoch, a.EncodedDek),
                a.EncryptedMetadata, new(target, pin.UserId, SHA256.HashData(a.EncryptedMetadata), a.OwnerProofSignature),
                rows.Select(r => new V8DeltaChunk(r.Ordinal, r.Revision, r.CiphertextLength,
                    Convert.ToHexString(r.CiphertextSha256), r.OriginKind == 2)).ToArray()));
            if (!Matches(a, exact, Digest(exact), pin.UserId)
                || V8ConferredFileVerification.VerifyMetadata(target, pin, card, exact.OwnerProof, exact.EncryptedMetadata) is null)
                return false;
            Baseline? baseline = null;
            if (a.ExpectedGeneration == 2)
            {
                var overlay = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, file, initial, pin, card, ct);
                if (overlay is null || overlay.IsOverlay != (canonical.Generation == 2
                    ? V8SequentialMarker.IsOverlayContinuation(canonical.ObjectManifest)
                    : V8DeltaMarker.HasOverlayInitial(canonical.ObjectManifest))) return false;
                var sequential = await ReadRetainedBaselineAsync(db, exact, a, pin, card, initial, overlay.Receipt, ct);
                if (sequential is null) return false;
                baseline = FromSequential(sequential);
            }
            else
            {
                bool unlinked = await V8RootUnlinkVisibility.ExistsAsync(db, file, ct);
                var current = await ValidateCommittedAsync(db, canonical, new(file, canonical.Generation), pin, ct,
                    allowTerminalUnlinkedForPair: unlinked, captureGeneration: a.ExpectedGeneration,
                    capture: (intent, refs) => baseline = FromDelta(intent, refs, Guid.Empty));
                if (current is null || baseline is null) return false;
            }
            CheckRows(exact, baseline, a, rows);
            return true;
        }
        catch (InvalidDataException) { return false; }
        catch (ArgumentException) { return false; }
    }
}
