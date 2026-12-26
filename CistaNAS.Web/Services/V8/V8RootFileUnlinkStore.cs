using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Dormant terminal unlink. Must not be routed until all catalog/read/write
/// consumers use the retained tombstone and the client can report failures.</summary>
internal sealed class V8RootFileUnlinkStore(AppDbContext db)
{
    internal async Task<V8DescriptorWriteResult> UnlinkAsync(string owner,
        V8RootFileUnlinkProof? supplied, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || supplied is not { PreviousName: { Mutation: { ParentNodeId: null, NodeRevision: 1 or 2,
                FileId: { } file } m, EncryptedName.Length: > 60 and <= 315,
                Signature.Length: 3309, NameLookupToken.Length: 64 } previous, Signature.Length: 3309 }
            || previous.OwnerId != owner || m.DeploymentId == Guid.Empty || m.VolumeId == Guid.Empty
            || m.KeyEpoch < 1 || m.NodeId == Guid.Empty || file == Guid.Empty
            || supplied.ObservedContentGeneration < 1 || supplied.OperationId == Guid.Empty)
            return V8DescriptorWriteResult.Invalid;

        var proof = supplied with { PreviousName = V8AtomicNamedCreate.Copy(previous),
            Signature = supplied.Signature.ToArray() };
        byte[] originalBytes = JsonSerializer.SerializeToUtf8Bytes(proof.PreviousName);
        if (originalBytes.Length > 8192) return V8DescriptorWriteResult.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("An isolated namespace write requires a standalone context.");

        Guid deployment = m.DeploymentId, volume = m.VolumeId;
        int epoch = m.KeyEpoch;
        var files = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var locked = await files.LockCatalogAuthorityAsync(deployment, volume, epoch, owner, ct);
        if (locked != V8DescriptorWriteResult.Written) return locked;
        var identity = await db.V8SigningIdentities.AsNoTracking()
            .SingleOrDefaultAsync(r => r.DeploymentId == deployment && r.UserId == owner, ct);
        if (identity is null) return V8DescriptorWriteResult.Invalid;
        var card = new V8ContactIdentityCard(deployment, owner, identity.SigningPublicKey, identity.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
                identity.EnrollmentSignature), deployment, owner)
            || !V8NamespaceRecords.VerifyRootUnlink(proof, new(owner, card.Fingerprint), card))
            return V8DescriptorWriteResult.Invalid;

        var tombstones = db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume);
        var replay = await tombstones.SingleOrDefaultAsync(r => r.FileId == file, ct);
        if (replay is not null)
            return replay.KeyEpoch == epoch && replay.NodeId == m.NodeId && replay.OperationId == proof.OperationId
                && replay.ObservedContentGeneration == proof.ObservedContentGeneration
                && replay.PreviousAuthenticatedName.AsSpan().SequenceEqual(originalBytes)
                && replay.OwnerUnlinkSignature.AsSpan().SequenceEqual(proof.Signature)
                ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        if (await tombstones.AnyAsync(r => r.KeyEpoch == epoch && r.OperationId == proof.OperationId, ct)
            || await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.KeyEpoch == epoch && r.OperationId == proof.OperationId, ct))
            return V8DescriptorWriteResult.Conflict;

        var names = db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(r => r.DeploymentId == deployment
            && r.VolumeId == volume && r.NodeId == m.NodeId && r.KeyEpoch == epoch && r.FileId == file
            && r.NodeRevision == m.NodeRevision && r.ParentNodeId == null && r.ParentCollisionKey == Guid.Empty);
        var live = await names.SingleOrDefaultAsync(ct);
        if (live is null || V8AtomicNamedCreate.Unpack(live, owner) is not { } actual
            || !CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual),
                V8AtomicNamedCreate.Digest(proof.PreviousName)))
            return V8DescriptorWriteResult.Conflict;

        var rename = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == deployment && r.VolumeId == volume && r.NodeId == m.NodeId, ct);
        V8AuthenticatedNamespaceRecord original;
        if (m.NodeRevision == 1 && rename is null) original = proof.PreviousName;
        else if (m.NodeRevision == 2 && rename is not null
            && V8RootRenameReadProof.Verify(proof.PreviousName, rename, card, proof.ObservedContentGeneration) is { } prior
            && prior.Mutation.OperationId != proof.OperationId)
            original = prior;
        else return V8DescriptorWriteResult.Conflict;
        var initialMutation = original.Mutation;

        var receipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file);
        if (await receipts.AnyAsync(r => r.CompletedGeneration == null, ct)
            || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == deployment && a.VolumeId == volume && a.FileId == file
                && !receipts.Any(r => r.SaveId == a.SaveId && r.OwnerId == a.OwnerId && r.KeyEpoch == a.KeyEpoch
                    && r.CompletedGeneration == a.ExpectedGeneration + 1), ct))
            return V8DescriptorWriteResult.Conflict;

        if (await V8DeltaCommittedStore.PendingOverlay(db, new(deployment, volume, file, epoch)).AnyAsync(ct)
            || await db.Set<V8DeltaDraftRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.FileId == file && r.AbandonedCatalogRevision == null, ct)
            || await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.FileId == file && !r.Committed && r.AbandonedCatalogRevision == null, ct))
            return V8DescriptorWriteResult.Conflict;
        var scope = new V8FileDekContext(deployment, volume, file, epoch);
        var canonical = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
            && r.Generation == proof.ObservedContentGeneration, ct);
        bool validInitial;
        if (canonical is not null && V8DeltaMarker.TryRead(canonical.ObjectManifest, out _, out _, out _))
        {
            validInitial = V8InitialNameLineage.TryRead(canonical, out var lineage) && lineage is not null
                && lineage.SaveId == initialMutation.OperationId && lineage.Generation == 1
                && CryptographicOperations.FixedTimeEquals(lineage.Sha256, V8AtomicNamedCreate.Digest(original))
                && await V8DeltaCommittedStore.ValidateCommittedAsync(db, canonical,
                    new(scope, proof.ObservedContentGeneration), new(owner, card.Fingerprint), ct) is not null;
        }
        else
        {
            // Renamed terminal lineage is initially enabled only for the
            // differential descriptor whose paired reader proves it.
            if (m.NodeRevision != 1) return V8DescriptorWriteResult.Conflict;
            var current = await files.ReadCommittedOwnAsync(scope, owner, proof.ObservedContentGeneration, ct);
            validInitial = current is { HasAtomicOwnerProof: true, Manifest: { } initial }
                && initial.InitialNameSaveId == initialMutation.OperationId && initial.InitialNameGeneration == 1
                && initial.NamedCreateSha256 is { Length: 32 } digest
                && CryptographicOperations.FixedTimeEquals(digest, V8AtomicNamedCreate.Digest(original));
        }
        if (!validInitial || !await receipts.AnyAsync(r => r.KeyEpoch == epoch && r.OwnerId == owner && r.SaveId == initialMutation.OperationId
                && r.CompletedGeneration == 1 && r.ExpectedGeneration == 0, ct))
            return V8DescriptorWriteResult.Conflict;

        var catalog = files.OwnedCatalog(deployment, volume, owner).Where(r => r.KeyEpoch == epoch);
        long? revision = await catalog.Select(r => r.CatalogRevision).SingleOrDefaultAsync(ct);
        if (revision is null || revision.Value < proof.ObservedContentGeneration || revision.Value == long.MaxValue
            || rename is not null && (rename.CatalogRevision <= rename.ObservedContentGeneration
                || rename.CatalogRevision > revision.Value))
            return V8DescriptorWriteResult.Conflict;
        if (await names.ExecuteDeleteAsync(ct) != 1
            || await catalog.Where(r => r.CatalogRevision == revision)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.CatalogRevision, revision + 1), ct) != 1)
            return V8DescriptorWriteResult.Conflict;
        db.Add(new V8NamespaceFileTombstoneRecord
        {
            DeploymentId = deployment, VolumeId = volume, FileId = file, KeyEpoch = epoch, NodeId = m.NodeId,
            OperationId = proof.OperationId, ObservedContentGeneration = proof.ObservedContentGeneration,
            CatalogRevision = revision.Value + 1, PreviousAuthenticatedName = originalBytes,
            OwnerUnlinkSignature = proof.Signature,
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }
}
