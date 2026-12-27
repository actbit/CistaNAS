using System.Text;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

public sealed record V8NamespaceSnapshot(Guid DeploymentId, Guid VolumeId, int KeyEpoch, long CatalogRevision,
    V8NamespaceSnapshotEntry[] Entries);
public sealed record V8NamespaceSnapshotEntry(V8AuthenticatedNamespaceRecord Name, V8ConferredFileProof? FileProof,
    byte[]? EncryptedFileMetadata,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] V8AuthenticatedNamespaceRecord? InitialName = null);
public sealed record V8VerifiedNamespaceEntry(string RelativePath, V8PinnedReadScope? FileScope, byte[]? VerifiedMetadata,
    V8AuthenticatedNamespaceRecord? AuthenticatedName = null);
public sealed record V8VerifiedNamespace(long CatalogRevision, IReadOnlyList<V8VerifiedNamespaceEntry> Entries);

/// <summary>All-or-nothing projection, only after verifying every name and file statement. Neither
/// the snapshot revision nor its completeness is signed; it is not standalone rollback protection.</summary>
public static class V8NamespaceProjection
{
    // Bounded full projection; all names and proofs still verify before any path is exposed.
    // 128 entries can include two name signatures plus a file signature and 4 KiB metadata each.
    public const int MaxEntries = 128;
    public const int MaxResponseBytes = 4 * 1024 * 1024;
    public const int MaxDepth = 16;
    private const int MaxPathBytes = 1024;

    public static V8VerifiedNamespace Open(V8NamespaceSnapshot snapshot, Guid deployment, Guid volume, int epoch,
        V8SlotSignerPin pin, V8ContactIdentityCard owner, byte[] groupKey, long minimumCatalogRevision = 0)
    {
        if (snapshot is null || deployment == Guid.Empty || volume == Guid.Empty || epoch < 1
            || snapshot.DeploymentId != deployment || snapshot.VolumeId != volume || snapshot.KeyEpoch != epoch
            || minimumCatalogRevision < 0 || snapshot.CatalogRevision < minimumCatalogRevision
            || snapshot.Entries is not { Length: <= MaxEntries }
            || !V8ContactIdentity.TryConfirmPin(owner, deployment, pin.UserId, pin.Fingerprint, out _))
            throw Invalid();
        var nodes = new Dictionary<Guid, (V8NamespaceMutation Mutation, string Name, V8PinnedReadScope? Scope, byte[]? Metadata, V8AuthenticatedNamespaceRecord Signed)>();
        var files = new HashSet<Guid>();
        foreach (var entry in snapshot.Entries)
        {
            if (entry?.Name?.Mutation is not { } m || m.DeploymentId != deployment || m.VolumeId != volume
                || m.KeyEpoch != epoch || m.NodeRevision > snapshot.CatalogRevision)
                throw Invalid();
            string name;
            try { name = V8NamespaceRecords.Open(m, pin, owner, entry.Name, groupKey); }
            catch (Exception ex) when (ex is ArgumentException or System.Security.Cryptography.CryptographicException)
            { throw Invalid(); }
            V8PinnedReadScope? scope = null;
            byte[]? metadata = null;
            if (m.FileId is { } file)
            {
                if (m.NodeRevision > 1)
                {
                    var first = entry.InitialName;
                    if (first?.Mutation is not { } prior || prior.DeploymentId != deployment || prior.VolumeId != volume
                        || prior.KeyEpoch != epoch || prior.FileId != file || prior.NodeId != m.NodeId
                        || prior.NodeRevision != 1 || prior.ContentGeneration != 1
                        || prior.OperationId == m.OperationId
                        || !V8NamespaceRecords.Verify(prior, pin, owner, first)
                        || m.NodeRevision == 2 && (m.PreviousNameSha256 is null
                            && (prior.ParentNodeId is not null || m.ParentNodeId is not null
                                || first.NameLookupToken == entry.Name.NameLookupToken)
                            || m.PreviousNameSha256 is not null && m.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(first))
                        || m.NodeRevision > 2 && m.PreviousNameSha256 is null) throw Invalid();
                }
                else if (m.NodeRevision != 1 || entry.InitialName is not null) throw Invalid();
                if (!files.Add(file) || entry.FileProof?.Scope is not { } candidate
                    || candidate.File != new V8FileDekContext(deployment, volume, file, epoch)
                    || candidate.ContentGeneration < m.ContentGeneration
                    || candidate.ContentGeneration > snapshot.CatalogRevision
                    || entry.EncryptedFileMetadata is null)
                    throw Invalid();
                metadata = V8ConferredFileVerification.VerifyMetadata(candidate, pin, owner, entry.FileProof,
                    entry.EncryptedFileMetadata) ?? throw Invalid();
                scope = candidate;
            }
            else
            {
                if (entry.FileProof is not null || entry.EncryptedFileMetadata is not null) throw Invalid();
                if (m.NodeRevision == 1)
                {
                    // The original immutable read projection allowed a signed
                    // revision-one directory with a separate operation ID.
                    // It has no linked history and confers no mutation authority.
                    if (entry.InitialName is not null) throw Invalid();
                }
                else
                {
                    var first = entry.InitialName;
                    if (first?.Mutation is not { FileId: null, NodeRevision: 1, ContentGeneration: 0 } prior
                        || prior.DeploymentId != deployment || prior.VolumeId != volume || prior.KeyEpoch != epoch
                        || prior.NodeId != m.NodeId || prior.OperationId != prior.NodeId || prior.OperationId == m.OperationId
                        || m.PreviousNameSha256 is null || !V8NamespaceRecords.Verify(prior, pin, owner, first)
                        || m.NodeRevision == 2 && m.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(first))
                        throw Invalid();
                }
            }
            if (!nodes.TryAdd(m.NodeId, (m, name, scope, metadata, entry.Name))) throw Invalid();
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var projected = new List<V8VerifiedNamespaceEntry>(nodes.Count);
        foreach (var node in nodes.Values)
        {
            var current = node;
            var path = new List<string>(MaxDepth) { current.Name };
            while (current.Mutation.ParentNodeId is { } parent)
            {
                if (path.Count == MaxDepth || !nodes.TryGetValue(parent, out current) || current.Mutation.FileId is not null)
                    throw Invalid();
                path.Add(current.Name);
            }
            path.Reverse();
            string relative = string.Join('/', path);
            if (Encoding.UTF8.GetByteCount(relative) > MaxPathBytes || !seen.Add(relative))
                throw Invalid();
            projected.Add(new(relative, node.Scope, node.Metadata, node.Signed));
        }
        return new(snapshot.CatalogRevision, projected.AsReadOnly());
    }

    private static InvalidDataException Invalid() => new("Invalid or incomplete verified V8 namespace.");
}
