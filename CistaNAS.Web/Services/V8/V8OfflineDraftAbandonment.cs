using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Exact retained pre-admission inventory. No signed new generation
/// exists yet; terminal rows and all reserved bytes remain charged.</summary>
internal static class V8OfflineDraftAbandonment
{
    internal sealed record Inventory(V8DeltaDraftRecord Draft, V8DeltaDraftChunkRecord[] Chunks,
        V8DeltaOverlayPageRecord[] Overlay);

    internal static bool EmptyMarker(V8DeltaDraftRecord r) => r.AbandonedCatalogRevision is null
        && r.AbandonedInventorySha256 is null && r.AbandonedReferenceSetSha256 is null;

    internal static string Digest(Inventory i)
    {
        var r = i.Draft;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("CistaNAS/v8/draft-abandonment/1\n"u8);
        hash.AppendData(Encoding.UTF8.GetBytes(FormattableString.Invariant(
            $"{r.DeploymentId:N}/{r.VolumeId:N}/{r.FileId:N}/{r.KeyEpoch}/{r.ExpectedGeneration}/{r.SaveId:N}/{r.BaselineSaveId:N}/{r.FormatVersion}/{r.OwnerFingerprint.ToUpperInvariant()}/{r.PlaintextLength}/{r.ChunkBytes}/{r.ReservedCiphertextBytes}/{Convert.ToHexString(r.PlanSha256)}\n")));
        hash.AppendData(Encoding.ASCII.GetBytes(V8OfflineOverlayAbandonment.InventoryDigest(i.Overlay) + "\n"));
        foreach (var c in i.Chunks.OrderBy(c => c.Ordinal))
            hash.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant(
                $"{c.Ordinal}/{c.Revision}/{c.CiphertextLength}/{(c.CiphertextSha256 is null ? "unbound" : Convert.ToHexString(c.CiphertextSha256))}\n")));
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    internal static async Task<Inventory> LoadAsync(AppDbContext db, V8DeltaDraftRecord draft,
        V8DeltaOverlayPageRecord[] overlay, CancellationToken ct)
    {
        var chunks = await db.Set<V8DeltaDraftChunkRecord>().AsNoTracking().Where(c =>
            c.DeploymentId == draft.DeploymentId && c.VolumeId == draft.VolumeId && c.FileId == draft.FileId
            && c.SaveId == draft.SaveId).OrderBy(c => c.Ordinal).Take(V8DeltaSavePreparation.MaxSupportedChangedChunks + 1).ToArrayAsync(ct);
        return new(draft, chunks, overlay);
    }

    internal static async Task<bool> VerifyAsync(AppDbContext db, Inventory inventory, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, IReadOnlyList<V8SaveOperationReceipt> receipts,
        V8OfflineOverlayAbandonment.Proposal? proposal, CancellationToken ct)
    {
        var r = inventory.Draft;
        if (r.DeploymentId != expected.DeploymentId || r.VolumeId != expected.VolumeId || r.KeyEpoch != expected.KeyEpoch
            || r.FormatVersion != 1 || r.OwnerId != pin.UserId
            || !string.Equals(r.OwnerFingerprint, pin.Fingerprint, StringComparison.OrdinalIgnoreCase)
            || r.ExpectedGeneration is < 2 or >= V8DeltaSavePreparation.MaxGeneration
            || r.PlanSha256 is not { Length: 32 } || inventory.Chunks.Length > V8DeltaSavePreparation.MaxSupportedChangedChunks
            || receipts.Any(x => x.FileId == r.FileId && x.SaveId == r.SaveId)
            || !receipts.Any(x => x.FileId == r.FileId && x.SaveId == r.BaselineSaveId
                && x.CompletedGeneration == r.ExpectedGeneration && x.OwnerId == pin.UserId && x.KeyEpoch == expected.KeyEpoch)
            || await db.Set<V8DeltaAdmissionRecord>().AnyAsync(x => x.DeploymentId == r.DeploymentId && x.VolumeId == r.VolumeId
                && x.FileId == r.FileId && x.SaveId == r.SaveId, ct)
            || await db.Set<V8SequentialAdmissionRecord>().AnyAsync(x => x.DeploymentId == r.DeploymentId && x.VolumeId == r.VolumeId
                && x.FileId == r.FileId && x.SaveId == r.SaveId, ct)
            || await db.Set<V8UploadAdmissionRecord>().AnyAsync(x => x.DeploymentId == r.DeploymentId && x.VolumeId == r.VolumeId
                && x.FileId == r.FileId && x.SaveId == r.SaveId, ct))
            return false;
        long? baselineLength = r.ExpectedGeneration == 2
            ? await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(x => x.DeploymentId == r.DeploymentId
                && x.VolumeId == r.VolumeId && x.FileId == r.FileId && x.SaveId == r.BaselineSaveId
                && x.ExpectedGeneration == 1 && x.OwnerId == pin.UserId && x.KeyEpoch == r.KeyEpoch)
                .Select(x => (long?)x.ExpectedPlaintextLength).SingleOrDefaultAsync(ct)
            : await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(x => x.DeploymentId == r.DeploymentId
                && x.VolumeId == r.VolumeId && x.FileId == r.FileId && x.SaveId == r.BaselineSaveId && x.Committed
                && x.ExpectedGeneration == r.ExpectedGeneration - 1 && x.OwnerId == pin.UserId && x.KeyEpoch == r.KeyEpoch)
                .Select(x => (long?)x.PlaintextLength).SingleOrDefaultAsync(ct);
        if (baselineLength is null) return false;
        var target = new V8PinnedReadScope(new(r.DeploymentId, r.VolumeId, r.FileId, r.KeyEpoch), r.ExpectedGeneration + 1);
        V8DeltaDraftPlan plan;
        try
        {
            plan = V8DeltaSavePreparation.CreateDraftPlan(target, r.BaselineSaveId, r.SaveId, baselineLength.Value,
                r.PlaintextLength, inventory.Chunks.Select(c => c.Ordinal).ToArray(), V8DeltaSavePreparation.MaxSupportedLength, V8DeltaSavePreparation.MaxSupportedChangedChunks);
        }
        catch (InvalidDataException) { return false; }
        if (r.ChunkBytes != plan.ChunkBytes || r.ReservedCiphertextBytes != plan.ReservedCiphertextBytes
            || !CryptographicOperations.FixedTimeEquals(r.PlanSha256, V8DeltaCommittedStore.DraftDigest(plan))
            || inventory.Chunks.Any(c => c.Revision != V8DeltaSavePreparation.RevisionForChange(target.ContentGeneration,
                    c.Ordinal < V8DeltaSavePreparation.ChunkCount(baselineLength.Value))
                || c.CiphertextLength != V8DeltaSavePreparation.BodyLength(plan.Length, c.Ordinal)
                || c.CiphertextSha256 is not null and not { Length: 32 }))
            return false;
        if (inventory.Overlay.Length > 0 && (!V8OfflineOverlayAbandonment.VerifyGroup(inventory.Overlay, expected, pin, receipts, proposal)
            || inventory.Overlay.Any(c => c.FileId != r.FileId || c.SaveId != r.SaveId
                || c.BaselineSaveId != r.BaselineSaveId || c.ExpectedGeneration != r.ExpectedGeneration))) return false;
        string digest = Digest(inventory);
        if (proposal is not null && proposal.FileId == r.FileId && proposal.SaveId == r.SaveId)
            return proposal.DraftInventorySha256 == digest && proposal.Generation == r.ExpectedGeneration
                && proposal.BaselineSaveId == r.BaselineSaveId && EmptyMarker(r)
                && proposal.InventorySha256 == V8OfflineOverlayAbandonment.InventoryDigest(inventory.Overlay)
                && expected.CatalogRevision >= r.ExpectedGeneration
                && !receipts.Any(x => x.FileId == r.FileId && x.CompletedGeneration > r.ExpectedGeneration);
        return r.AbandonedCatalogRevision is long cut && cut >= r.ExpectedGeneration && cut <= expected.CatalogRevision
            && r.AbandonedInventorySha256 is { Length: 32 } && Convert.ToHexString(r.AbandonedInventorySha256) == digest
            && r.AbandonedReferenceSetSha256 is { Length: 32 }
            && inventory.Overlay.All(c => c.AbandonedCatalogRevision == cut && c.AbandonedReferenceSetSha256 is { Length: 32 }
                && CryptographicOperations.FixedTimeEquals(c.AbandonedReferenceSetSha256, r.AbandonedReferenceSetSha256));
    }
}
