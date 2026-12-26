using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// The existing receipt primary key is the operation ID and its unique
// node/revision index already supports multiple immutable transitions.
// Resolve exactly one continuous chain to the original signed G1 name.
internal static class V8FileNameHistory
{
    internal const int MaxReceipts = V8PairedSnapshotVerifier.MaxReceipts;

    internal static async Task<V8NamespaceRenameReceiptRecord[]> ReadAsync(AppDbContext db,
        Guid deployment, Guid volume, Guid node, CancellationToken ct)
        => await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume && r.NodeId == node)
            .OrderBy(r => r.NodeRevision).Take(MaxReceipts + 1).ToArrayAsync(ct);

    internal static V8AuthenticatedNamespaceRecord? Verify(V8AuthenticatedNamespaceRecord current,
        IReadOnlyList<V8NamespaceRenameReceiptRecord> receipts, V8ContactIdentityCard owner,
        long contentGeneration, long catalogRevision)
    {
        if (current.Mutation is not { FileId: { } file } final || file == Guid.Empty
            || final.DeploymentId != owner.DeploymentId || final.NodeRevision < 1
            || final.NodeRevision != 1L + receipts.Count || receipts.Count > MaxReceipts
            || contentGeneration < 1 || final.ContentGeneration < 1
            || final.ContentGeneration > contentGeneration || catalogRevision < contentGeneration
            || final.NodeRevision > catalogRevision || current.OwnerId != owner.UserId)
            return null;
        var pin = new V8SlotSignerPin(owner.UserId, owner.Fingerprint);
        if (!V8NamespaceRecords.Verify(final, pin, owner, current)) return null;
        if (receipts.Count == 0) return final.ContentGeneration == 1 ? current : null;
        var ordered = receipts.OrderBy(r => r.NodeRevision).ToArray();
        var operations = new HashSet<Guid>();
        var previous = current;
        long lastRenameCatalog = catalogRevision == long.MaxValue ? long.MaxValue : catalogRevision + 1;
        for (int i = ordered.Length - 1; i >= 0; i--)
        {
            var row = ordered[i];
            var next = previous.Mutation;
            if (row is not { PreviousAuthenticatedName.Length: > 0 and <= 8192,
                    NewAuthenticatedName.Length: > 0 and <= 8192 }
                || row.DeploymentId != final.DeploymentId || row.VolumeId != final.VolumeId
                || row.KeyEpoch != final.KeyEpoch || row.NodeId != final.NodeId
                || row.OperationId != next.OperationId || !operations.Add(row.OperationId)
                || row.NodeRevision != i + 2 || next.NodeRevision != i + 2
                || row.ObservedContentGeneration != next.ContentGeneration
                || next.IsReplacement != (row.ReplacementSignature is not null)
                || row.ReplacementSignature is not null && row.ReplacementSignature.Length != 3309
                || row.ObservedContentGeneration < 1 || row.ObservedContentGeneration > contentGeneration
                || row.CatalogRevision <= row.ObservedContentGeneration || row.CatalogRevision > catalogRevision
                || row.CatalogRevision >= lastRenameCatalog
                || !JsonSerializer.SerializeToUtf8Bytes(previous).AsSpan().SequenceEqual(row.NewAuthenticatedName))
                return null;
            V8AuthenticatedNamespaceRecord? prior;
            try { prior = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(row.PreviousAuthenticatedName); }
            catch (JsonException) { return null; }
            if (prior?.Mutation is not { } old || prior.OwnerId != owner.UserId
                || old.DeploymentId != final.DeploymentId || old.VolumeId != final.VolumeId
                || old.KeyEpoch != final.KeyEpoch || old.NodeId != final.NodeId || old.FileId != file
                || old.NodeRevision != i + 1 || old.ContentGeneration < 1
                || old.ContentGeneration > next.ContentGeneration || old.OperationId == next.OperationId
                || next.PreviousNameSha256 is null && old.ParentNodeId == next.ParentNodeId
                    && prior.NameLookupToken == previous.NameLookupToken
                || !JsonSerializer.SerializeToUtf8Bytes(prior).AsSpan().SequenceEqual(row.PreviousAuthenticatedName)
                || !V8NamespaceRecords.Verify(old, pin, owner, prior))
                return null;
            // Only the original legacy first-root rename may be unlinked;
            // every new move signs the complete predecessor digest.
            if (next.PreviousNameSha256 is { } linked)
            {
                if (linked != V8NamespaceRecords.PreviousNameDigest(prior)) return null;
            }
            else if (next.NodeRevision != 2 || old.ParentNodeId is not null || next.ParentNodeId is not null)
                return null;
            previous = prior;
            lastRenameCatalog = row.CatalogRevision;
        }
        return previous.Mutation is { NodeRevision: 1, ContentGeneration: 1 } first
            && !operations.Contains(first.OperationId) ? previous : null;
    }
}
