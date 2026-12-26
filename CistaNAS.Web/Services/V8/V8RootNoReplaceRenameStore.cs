using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Isolated first root rename; not an endpoint and not mounted until reads
/// and paired restore can validate name history. No file object access.</summary>
internal sealed class V8RootNoReplaceRenameStore(AppDbContext db)
{
    internal async Task<V8DescriptorWriteResult> RenameFirstRootFileAsync(string owner,
        V8AuthenticatedNamespaceRecord? previous, V8AuthenticatedNamespaceRecord? proposed,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || previous is not { Mutation: { } before, EncryptedName.Length: > 60 and <= 315,
                Signature.Length: 3309, NameLookupToken.Length: 64 }
            || proposed is not { Mutation: { } after, EncryptedName.Length: > 60 and <= 315,
                Signature.Length: 3309, NameLookupToken.Length: 64 }
            || previous.OwnerId != owner || proposed.OwnerId != owner
            || before.DeploymentId == Guid.Empty || before.VolumeId == Guid.Empty || before.KeyEpoch < 1
            || before.NodeId == Guid.Empty || before.FileId is not { } file || file == Guid.Empty
            || before.ParentNodeId is not null || after.ParentNodeId is not null
            || before.OperationId == Guid.Empty || after.OperationId == Guid.Empty || after.OperationId == before.OperationId
            || before.NodeRevision != 1 || after.NodeRevision != 2
            || before.ContentGeneration != 1 || after.ContentGeneration < 1
            || after.DeploymentId != before.DeploymentId || after.VolumeId != before.VolumeId
            || after.KeyEpoch != before.KeyEpoch || after.NodeId != before.NodeId || after.FileId != file
            || previous.NameLookupToken == proposed.NameLookupToken)
            return V8DescriptorWriteResult.Invalid;

        previous = V8AtomicNamedCreate.Copy(previous);
        proposed = V8AtomicNamedCreate.Copy(proposed);
        byte[] previousBytes = JsonSerializer.SerializeToUtf8Bytes(previous);
        byte[] proposedBytes = JsonSerializer.SerializeToUtf8Bytes(proposed);
        if (previousBytes.Length > 8192 || proposedBytes.Length > 8192)
            return V8DescriptorWriteResult.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("An isolated namespace write requires a standalone context.");

        Guid deployment = before.DeploymentId, volume = before.VolumeId;
        int epoch = before.KeyEpoch;
        var files = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var locked = await files.LockCatalogAuthorityAsync(deployment, volume, epoch, owner, ct);
        if (locked != V8DescriptorWriteResult.Written) return locked;
        var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == deployment && x.UserId == owner, ct);
        if (identity is null) return V8DescriptorWriteResult.Invalid;
        var card = new V8ContactIdentityCard(identity.DeploymentId, identity.UserId,
            identity.SigningPublicKey, identity.Fingerprint);
        var pin = new V8SlotSignerPin(owner, card.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
                identity.EnrollmentSignature), deployment, owner)
            || !V8NamespaceRecords.Verify(before, pin, card, previous)
            || !V8NamespaceRecords.Verify(after, pin, card, proposed))
            return V8DescriptorWriteResult.Invalid;

        var names = db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(n => n.DeploymentId == deployment && n.VolumeId == volume);
        var row = await names.SingleOrDefaultAsync(n => n.NodeId == before.NodeId, ct);
        var actual = row is null ? null : V8AtomicNamedCreate.Unpack(row, owner);
        var priorReplay = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(
            r => r.DeploymentId == deployment && r.VolumeId == volume && r.KeyEpoch == epoch
                && r.OperationId == after.OperationId, ct);
        if (priorReplay is not null)
        {
            if (priorReplay.NodeId != before.NodeId || priorReplay.NodeRevision != after.NodeRevision
                || priorReplay.ObservedContentGeneration != after.ContentGeneration
                || !priorReplay.PreviousAuthenticatedName.AsSpan().SequenceEqual(previousBytes)
                || !priorReplay.NewAuthenticatedName.AsSpan().SequenceEqual(proposedBytes))
                return V8DescriptorWriteResult.Conflict;
            if (actual is not null)
                return CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual),
                    V8AtomicNamedCreate.Digest(proposed))
                    ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;

            // A terminally unlinked renamed differential has no live node,
            // but its exact signed historical rename can still be acknowledged.
            // Do not resurrect the name or increment the catalog.
            if (row is not null || await names.AnyAsync(n => n.FileId == file, ct))
                return V8DescriptorWriteResult.Conflict;
            var terminal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.KeyEpoch == epoch
                && r.FileId == file && r.NodeId == before.NodeId, ct);
            if (terminal is null || !terminal.PreviousAuthenticatedName.AsSpan().SequenceEqual(proposedBytes)
                || V8RootUnlinkVisibility.VerifyOriginal(terminal, card, priorReplay) is not { } initial
                || !CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(initial),
                    V8AtomicNamedCreate.Digest(previous)))
                return V8DescriptorWriteResult.Conflict;
            var retained = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
                && r.Generation == terminal.ObservedContentGeneration, ct);
            long? catalogRevision = await files.OwnedCatalog(deployment, volume, owner)
                .Where(r => r.KeyEpoch == epoch).Select(r => r.CatalogRevision).SingleOrDefaultAsync(ct);
            return retained is not null && V8DeltaMarker.TryRead(retained.ObjectManifest, out _, out _, out _)
                && V8InitialNameLineage.TryRead(retained, out var anchor) && anchor is not null
                && anchor.SaveId == before.OperationId && anchor.Generation == 1
                && CryptographicOperations.FixedTimeEquals(anchor.Sha256, V8AtomicNamedCreate.Digest(initial))
                && catalogRevision >= terminal.CatalogRevision
                ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        }

        if (actual is null || !CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual),
                V8AtomicNamedCreate.Digest(previous))
            || await names.AnyAsync(n => n.KeyEpoch != epoch || n.ParentCollisionKey == Guid.Empty
                && n.NameLookupToken == proposed.NameLookupToken, ct))
            return V8DescriptorWriteResult.Conflict;

        var scope = new V8FileDekContext(deployment, volume, file, epoch);
        // Do not mutate the name while a differential transfer is admitted
        // and not yet published. The same catalog authority lock fences both.
        if (await V8DeltaCommittedStore.PendingOverlay(db, new(deployment, volume, file, epoch)).AnyAsync(ct)
            || await db.Set<V8DeltaDraftRecord>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.AbandonedCatalogRevision == null, ct)
            || await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && !r.Committed && r.AbandonedCatalogRevision == null, ct))
            return V8DescriptorWriteResult.Conflict;
        var canonical = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
            && r.Generation == after.ContentGeneration, ct);
        bool validInitial;
        if (canonical is not null && V8DeltaMarker.TryRead(canonical.ObjectManifest, out _, out _, out _))
        {
            validInitial = V8InitialNameLineage.TryRead(canonical, out var lineage) && lineage is not null
                && lineage.SaveId == before.OperationId && lineage.Generation == 1
                && CryptographicOperations.FixedTimeEquals(lineage.Sha256, V8AtomicNamedCreate.Digest(previous))
                && await V8DeltaCommittedStore.ValidateCommittedAsync(db, canonical, new(scope, after.ContentGeneration), pin, ct) is not null;
        }
        else
        {
            var descriptor = await files.ReadCommittedOwnAsync(scope, owner, after.ContentGeneration, ct);
            var initial = descriptor?.Manifest;
            validInitial = descriptor is { HasAtomicOwnerProof: true } && initial is not null
                && initial.InitialNameSaveId == before.OperationId && initial.InitialNameGeneration == 1
                && initial.NamedCreateSha256 is { Length: 32 } original
                && CryptographicOperations.FixedTimeEquals(original, V8AtomicNamedCreate.Digest(previous));
        }
        if (!validInitial || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
                && r.OwnerId == owner && r.SaveId == before.OperationId && r.CompletedGeneration == 1
                && r.ExpectedGeneration == 0, ct))
            return V8DescriptorWriteResult.Conflict;

        var catalog = files.OwnedCatalog(deployment, volume, owner).Where(v => v.KeyEpoch == epoch);
        long? revision = await catalog.Select(v => v.CatalogRevision).SingleOrDefaultAsync(ct);
        if (revision is null || revision.Value < 1 || revision.Value == long.MaxValue) return V8DescriptorWriteResult.Conflict;
        if (await names.Where(n => n.NodeId == before.NodeId && n.NodeRevision == 1)
                .ExecuteUpdateAsync(u => u.SetProperty(n => n.NodeRevision, after.NodeRevision)
                    .SetProperty(n => n.NameLookupToken, proposed.NameLookupToken)
                    .SetProperty(n => n.EncryptedName, V8AtomicNamedCreate.Pack(proposed))
                    .SetProperty(n => n.OwnerNameSignature, proposed.Signature), ct) != 1
            || await catalog.Where(v => v.CatalogRevision == revision)
                .ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, revision + 1), ct) != 1)
            return V8DescriptorWriteResult.Conflict;

        db.Add(new V8NamespaceRenameReceiptRecord
        {
            DeploymentId = deployment, VolumeId = volume, KeyEpoch = epoch, NodeId = before.NodeId,
            OperationId = after.OperationId, NodeRevision = after.NodeRevision,
            ObservedContentGeneration = after.ContentGeneration, CatalogRevision = revision.Value + 1,
            PreviousAuthenticatedName = previousBytes, NewAuthenticatedName = proposedBytes
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }
}
