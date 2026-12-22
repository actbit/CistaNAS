using System.Data;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Guarded small namespace snapshot. No object I/O, filenames or group keys server-side.</summary>
internal sealed class V8NamespaceReadService(AppDbContext db, IStorageProvider storage)
{
    internal async Task<V8NamespaceSnapshot?> ListAsync(Guid deployment, Guid volume, int epoch, string caller,
        Guid? receiverSlot, CancellationToken ct)
    {
        if (deployment == Guid.Empty || volume == Guid.Empty || epoch < 1 || receiverSlot == Guid.Empty
            || string.IsNullOrWhiteSpace(caller) || caller.Length > 256) return null;
        // A whole snapshot is intentional: a paged reader could see inconsistent parent paths
        // or blend pre-revoke and post-revoke state. No storage request occurs inside this transaction.
        await using var tx = await db.Database.BeginTransactionAsync(db.Database.IsSqlite()
            ? IsolationLevel.Serializable : IsolationLevel.RepeatableRead, ct);
        var volumeScope = await db.V8VolumeAuthorities.AsNoTracking().Where(v => v.DeploymentId == deployment
            && v.VolumeId == volume && v.KeyEpoch == epoch && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision.HasValue
            && v.OwnerPasswordWrappedGroupKey != null && (receiverSlot != null || v.OwnerId == caller))
            .Select(v => new { v.OwnerId, Revision = v.CatalogRevision!.Value }).SingleOrDefaultAsync(ct);
        if (volumeScope is null || volumeScope.Revision < 0) return null;

        if (receiverSlot is { } incoming && await new V8VolumeSlotRegistry(db)
            .ReadEnvelopeAsync(deployment, caller, incoming, volume, epoch, ct) is null) return null;
        var rows = await db.Set<V8NamespaceNodeRecord>().AsNoTracking()
            .Where(n => n.DeploymentId == deployment && n.VolumeId == volume)
            .OrderBy(n => n.NodeId).Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        if (rows.Length > V8NamespaceProjection.MaxEntries || rows.Any(n => n.KeyEpoch != epoch))
            return null;
        var descriptors = new V8FileDescriptorStore(db);
        var recipient = new V8RecipientFileReadService(db, storage);
        var entries = new List<V8NamespaceSnapshotEntry>(rows.Length);
        bool verifiedRecipient = receiverSlot is null;
        foreach (var row in rows)
        {
            var record = V8AtomicNamedCreate.Unpack(row, volumeScope.OwnerId);
            if (record is null || record.Mutation.NodeRevision < 1 || record.Mutation.NodeRevision > volumeScope.Revision)
                return null;
            if (row.FileId is not { } file)
            {
                entries.Add(new(record, null, null));
                continue;
            }
            var scope = new V8FileDekContext(deployment, volume, file, epoch);
            var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f => f.DeploymentId == deployment
                && f.VolumeId == volume && f.KeyEpoch == epoch && f.FileId == file)
                .Select(f => (long?)f.Generation).SingleOrDefaultAsync(ct);
            var m = record.Mutation;
            if (current is not { } generation || m.ContentGeneration < 1 || generation != m.ContentGeneration
                || generation > volumeScope.Revision || m.OperationId == Guid.Empty
                || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
                    && r.OwnerId == volumeScope.OwnerId && r.SaveId == m.OperationId
                    && r.CompletedGeneration == m.ContentGeneration && r.ExpectedGeneration == m.ContentGeneration - 1, ct))
                return null;
            V8FileDescriptor? descriptor;
            // Authenticates the complete roster and signed slot attachment once, inside the same
            // snapshot. All later descriptors share the same volume/epoch/owner and authorization.
            if (!verifiedRecipient)
            {
                descriptor = await recipient.DescribeAsync(scope, caller, receiverSlot!.Value, generation, ct);
                verifiedRecipient = descriptor is not null;
            }
            else descriptor = await descriptors.ReadCommittedOwnAsync(scope, volumeScope.OwnerId, generation, ct);
            if (descriptor is not { HasAtomicOwnerProof: true, OwnerProof: { } proof }
                || descriptor.EncryptedMetadata is not { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes }
                || (descriptor.Manifest?.NamedCreateSha256 is not { Length: 32 } hash
                    || !CryptographicOperations.FixedTimeEquals(hash, V8AtomicNamedCreate.Digest(record))))
                return null;
            entries.Add(new(record, proof, descriptor.EncryptedMetadata));
        }
        // Do not expose a directory-only snapshot to a receiver until a reusable verified
        // recipient-grant service is factored out. Empty means no data to reveal.
        if (!verifiedRecipient && entries.Count > 0) return null;
        await tx.CommitAsync(ct);
        return new(deployment, volume, epoch, volumeScope.Revision, entries.ToArray());
    }
}
