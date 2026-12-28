using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Dormant owner-only creation of immutable root directories; a row is
/// also its exact operation result until namespace mutation is supported.</summary>
internal sealed class V8NamespaceDirectoryStore(AppDbContext db)
{
    internal Task<V8DescriptorWriteResult> CreateRootAsync(Guid deployment, Guid volume, int epoch,
        string owner, V8AuthenticatedNamespaceRecord? supplied, CancellationToken ct = default)
        => CreateAsync(deployment, volume, epoch, owner, supplied, parentMode: 0, ct);

    internal Task<V8DescriptorWriteResult> CreateRootChildAsync(Guid deployment, Guid volume, int epoch,
        string owner, V8AuthenticatedNamespaceRecord? supplied, CancellationToken ct = default)
        => CreateAsync(deployment, volume, epoch, owner, supplied, parentMode: 1, ct);

    internal Task<V8DescriptorWriteResult> CreateNestedAsync(Guid deployment, Guid volume, int epoch,
        string owner, V8AuthenticatedNamespaceRecord? supplied, CancellationToken ct = default)
        => CreateAsync(deployment, volume, epoch, owner, supplied, parentMode: 2, ct);

    private async Task<V8DescriptorWriteResult> CreateAsync(Guid deployment, Guid volume, int epoch,
        string owner, V8AuthenticatedNamespaceRecord? supplied, int parentMode, CancellationToken ct)
    {
        if (deployment == Guid.Empty || volume == Guid.Empty || epoch < 1 || string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || supplied is not { Mutation: { } m, EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength, Signature.Length: 3309,
                NameLookupToken.Length: 64 } || supplied.OwnerId != owner
            || m.DeploymentId != deployment || m.VolumeId != volume || m.KeyEpoch != epoch
            || (parentMode != 0 ? m.ParentNodeId is null || m.ParentNodeId == Guid.Empty : m.ParentNodeId is not null)
            || m.FileId is not null || m.NodeRevision != 1
            || m.ContentGeneration != 0 || m.NodeId == Guid.Empty || m.NodeId != m.OperationId)
            return V8DescriptorWriteResult.Invalid;
        var record = V8AtomicNamedCreate.Copy(supplied);
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("An isolated namespace write requires a standalone context.");

        var files = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var scope = await files.LockCatalogAuthorityAsync(deployment, volume, epoch, owner, ct);
        if (scope != V8DescriptorWriteResult.Written) return scope;
        if (await V8SequentialInitialNameBinding.HasPendingAsync(db, deployment, volume, ct)) return V8DescriptorWriteResult.Conflict;
        var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == deployment && x.UserId == owner, ct);
        if (identity is null) return V8DescriptorWriteResult.Invalid;
        var card = new V8ContactIdentityCard(identity.DeploymentId, identity.UserId, identity.SigningPublicKey,
            identity.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
                identity.EnrollmentSignature), deployment, owner)
            || !V8NamespaceRecords.Verify(m, new(owner, card.Fingerprint), card, record))
            return V8DescriptorWriteResult.Invalid;

        var names = db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(n =>
            n.DeploymentId == deployment && n.VolumeId == volume);
        Guid collisionParent = m.ParentNodeId ?? Guid.Empty;
        if (parentMode == 2)
        {
            if (!await V8DirectoryParentChain.VerifyAsync(db, m, card, ct)) return V8DescriptorWriteResult.Conflict;
        }
        else if (m.ParentNodeId is { } parent)
        {
            var root = await names.SingleOrDefaultAsync(n => n.NodeId == parent && n.KeyEpoch == epoch
                && n.NodeRevision == 1 && n.ParentNodeId == null && n.ParentCollisionKey == Guid.Empty && n.FileId == null, ct);
            if (root is null || V8AtomicNamedCreate.Unpack(root, owner) is not { Mutation: { ContentGeneration: 0 } parentMutation } signedParent
                || parentMutation.NodeId != parentMutation.OperationId
                || !V8NamespaceRecords.Verify(parentMutation, new(owner, card.Fingerprint), card, signedParent))
                return V8DescriptorWriteResult.Conflict;
        }
        var existing = await names.SingleOrDefaultAsync(n => n.NodeId == m.NodeId, ct);
        if (existing is not null)
        {
            var prior = V8AtomicNamedCreate.Unpack(existing, owner);
            return prior is not null && CryptographicOperations.FixedTimeEquals(
                V8AtomicNamedCreate.Digest(prior), V8AtomicNamedCreate.Digest(record))
                ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        }
        // A terminal or moved directory identity is never reused as an initial
        // creation, even after its original name becomes available again.
        if (await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
            && r.VolumeId == volume && r.NodeId == m.NodeId, ct)
            || await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.NodeId == m.NodeId, ct))
            return V8DescriptorWriteResult.Conflict;
        if (await names.AnyAsync(n => n.KeyEpoch != epoch || n.ParentCollisionKey == collisionParent
                && n.NameLookupToken == record.NameLookupToken, ct)
            || await names.CountAsync(ct) >= V8NamespaceProjection.MaxEntries)
            return V8DescriptorWriteResult.Conflict;

        if (await V8AtomicNamedCreate.InsertAsync(db, record, ct) != 1
            || await files.OwnedCatalog(deployment, volume, owner).Where(v => v.KeyEpoch == epoch
                && v.CatalogRevision < V8PairedSnapshotVerifier.MaxReceipts)
                .ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision + 1), ct) != 1)
            return V8DescriptorWriteResult.Conflict;
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }
}
