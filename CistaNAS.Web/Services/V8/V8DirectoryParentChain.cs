using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Validate topology against one bounded catalog snapshot. The server cannot
// decrypt names or path byte lengths; clients enforce canonical plaintext paths.
internal static class V8DirectoryParentChain
{
    internal static bool TryDepth(IReadOnlyDictionary<Guid, V8NamespaceNodeRecord> directories,
        Guid deployment, Guid volume, int epoch, Guid child, Guid? parent, out int depth,
        Func<V8NamespaceNodeRecord, bool>? verify = null)
    {
        depth = 0;
        if (child == Guid.Empty || directories.Count > V8NamespaceProjection.MaxEntries) return false;
        var seen = new HashSet<Guid> { child };
        while (parent is Guid id)
        {
            if (id == Guid.Empty || ++depth >= V8NamespaceProjection.MaxDepth || !seen.Add(id)
                || !directories.TryGetValue(id, out var directory) || directory.NodeId != id
                || directory.DeploymentId != deployment || directory.VolumeId != volume || directory.KeyEpoch != epoch
                || directory.FileId is not null || directory.NodeRevision < 1
                || (directory.ParentNodeId ?? Guid.Empty) != directory.ParentCollisionKey
                || verify is not null && !verify(directory))
                return false;
            parent = directory.ParentNodeId;
        }
        return true;
    }

    // All ancestor signatures and their immutable directory operation IDs
    // are verified under the caller's existing volume catalog write fence.
    internal static async Task<bool> VerifyAsync(AppDbContext db, V8NamespaceMutation child,
        V8ContactIdentityCard card, CancellationToken ct)
    {
        if (child.ParentNodeId is null) return false;
        var rows = await db.Set<V8NamespaceNodeRecord>().AsNoTracking()
            .Where(n => n.DeploymentId == child.DeploymentId && n.VolumeId == child.VolumeId && n.FileId == null)
            .Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        if (rows.Length > V8NamespaceProjection.MaxEntries) return false;
        long? revision = await db.V8VolumeAuthorities.AsNoTracking().Where(v => v.DeploymentId == child.DeploymentId
            && v.VolumeId == child.VolumeId && v.KeyEpoch == child.KeyEpoch && v.OwnerId == card.UserId && !v.IsRetired)
            .Select(v => v.CatalogRevision).SingleOrDefaultAsync(ct);
        var history = await V8DirectoryHistory.ReadAsync(db, child.DeploymentId, child.VolumeId, child.KeyEpoch, ct);
        if (revision is null || history is null) return false;
        return TryDepth(rows.ToDictionary(n => n.NodeId), child.DeploymentId, child.VolumeId, child.KeyEpoch,
            child.NodeId, child.ParentNodeId, out _, row =>
                V8DirectoryHistory.VerifyLive(V8AtomicNamedCreate.Unpack(row, card.UserId),
                    history.GetValueOrDefault(row.NodeId) ?? [], card, revision.Value) is not null);
    }
}
