using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Terminal exact signed-but-unpublished differential reservation.</summary>
internal static class V8OfflineAdmissionAbandonment
{
    internal sealed record Inventory(V8DeltaAdmissionRecord Admission, V8DeltaChunkRecord[] Chunks, V8DeltaOverlayPageRecord[] Overlay);
    internal static bool EmptyMarker(V8DeltaAdmissionRecord a) => a.AbandonedCatalogRevision is null
        && a.AbandonedInventorySha256 is null && a.AbandonedReferenceSetSha256 is null;

    internal static async Task<Inventory> LoadAsync(AppDbContext db, V8DeltaAdmissionRecord a,
        V8DeltaOverlayPageRecord[] overlay, CancellationToken ct)
    {
        int count = a.PlaintextLength is >= 0 and <= V8DeltaSavePreparation.MaxSupportedLength
            ? V8DeltaSavePreparation.ChunkCount(a.PlaintextLength) : 0;
        var rows = await db.Set<V8DeltaChunkRecord>().AsNoTracking().Where(r => r.DeploymentId == a.DeploymentId
            && r.VolumeId == a.VolumeId && r.FileId == a.FileId && r.SaveId == a.SaveId)
            .OrderBy(r => r.Ordinal).Take(count + 1).ToArrayAsync(ct);
        return new(a, rows, overlay);
    }

    internal static string Digest(Inventory i)
    {
        var a = i.Admission;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("CistaNAS/v8/signed-admission-abandonment/1\n"u8);
        hash.AppendData(Encoding.UTF8.GetBytes(FormattableString.Invariant(
            $"{a.DeploymentId:N}/{a.VolumeId:N}/{a.FileId:N}/{a.KeyEpoch}/{a.ExpectedGeneration}/{a.SaveId:N}/{a.BaselineSaveId:N}/{a.FormatVersion}/{a.PlaintextLength}/{a.ChunkBytes}/{a.ReservedCiphertextBytes}/{Convert.ToHexString(a.IntentSha256)}/{Convert.ToHexString(SHA256.HashData(a.BaselineEncryptedMetadata))}/{Convert.ToHexString(SHA256.HashData(a.BaselineOwnerProofSignature))}\n")));
        hash.AppendData(Encoding.ASCII.GetBytes(V8OfflineOverlayAbandonment.InventoryDigest(i.Overlay) + "\n"));
        foreach (var c in i.Chunks.OrderBy(c => c.Ordinal))
            hash.AppendData(Encoding.ASCII.GetBytes(FormattableString.Invariant(
                $"{c.Ordinal}/{c.Revision}/{c.OriginKind}/{c.OriginSaveId:N}/{c.CiphertextLength}/{Convert.ToHexString(c.CiphertextSha256)}\n")));
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    internal static async Task<bool> VerifyAsync(AppDbContext db, Inventory inventory, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, IReadOnlyList<V8SaveOperationReceipt> receipts,
        V8OfflineOverlayAbandonment.Proposal? proposal, CancellationToken ct)
    {
        var a = inventory.Admission;
        if (a.DeploymentId != expected.DeploymentId || a.VolumeId != expected.VolumeId || a.KeyEpoch != expected.KeyEpoch
            || a.Committed || a.ExpectedGeneration is < 2 or >= V8DeltaSavePreparation.MaxGeneration
            || a.OwnerId != pin.UserId || a.IntentSha256 is not { Length: 32 }
            || receipts.Any(r => r.FileId == a.FileId && r.SaveId == a.SaveId)
            || !receipts.Any(r => r.FileId == a.FileId && r.SaveId == a.BaselineSaveId
                && r.CompletedGeneration == a.ExpectedGeneration && r.OwnerId == pin.UserId && r.KeyEpoch == expected.KeyEpoch)
            || await db.Set<V8DeltaDraftRecord>().AnyAsync(r => r.DeploymentId == a.DeploymentId && r.VolumeId == a.VolumeId
                && r.FileId == a.FileId && r.SaveId == a.SaveId, ct)
            || await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.DeploymentId == a.DeploymentId && r.VolumeId == a.VolumeId
                && r.FileId == a.FileId && r.SaveId == a.SaveId, ct)
            || await db.Set<V8UploadAdmissionRecord>().AnyAsync(r => r.DeploymentId == a.DeploymentId && r.VolumeId == a.VolumeId
                && r.FileId == a.FileId && r.SaveId == a.SaveId, ct)
            || !await V8DeltaCommittedStore.VerifyUnpublishedAdmissionAsync(db, a, inventory.Chunks, pin, ct))
            return false;
        if (inventory.Overlay.Length > 0 && (!V8OfflineOverlayAbandonment.VerifyGroup(inventory.Overlay, expected, pin, receipts, proposal)
            || inventory.Overlay.Any(r => r.FileId != a.FileId || r.SaveId != a.SaveId
                || r.BaselineSaveId != a.BaselineSaveId || r.ExpectedGeneration != a.ExpectedGeneration))) return false;
        string digest = Digest(inventory);
        if (proposal is not null && proposal.FileId == a.FileId && proposal.SaveId == a.SaveId)
            return proposal.AdmissionInventorySha256 == digest && proposal.Generation == a.ExpectedGeneration
                && proposal.BaselineSaveId == a.BaselineSaveId && EmptyMarker(a)
                && proposal.InventorySha256 == V8OfflineOverlayAbandonment.InventoryDigest(inventory.Overlay)
                && expected.CatalogRevision >= a.ExpectedGeneration
                && !receipts.Any(r => r.FileId == a.FileId && r.CompletedGeneration > a.ExpectedGeneration);
        return a.AbandonedCatalogRevision is long cut && cut >= a.ExpectedGeneration && cut <= expected.CatalogRevision
            && a.AbandonedInventorySha256 is { Length: 32 } && Convert.ToHexString(a.AbandonedInventorySha256) == digest
            && a.AbandonedReferenceSetSha256 is { Length: 32 }
            && inventory.Overlay.All(r => r.AbandonedCatalogRevision == cut && r.AbandonedReferenceSetSha256 is { Length: 32 }
                && CryptographicOperations.FixedTimeEquals(r.AbandonedReferenceSetSha256, a.AbandonedReferenceSetSha256));
    }
}
