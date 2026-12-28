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
        => await RenameAsync(owner, previous, proposed, general: false, replacementSignature: null, ct);

    internal Task<V8DescriptorWriteResult> MoveFileAsync(string owner,
        V8AuthenticatedNamespaceRecord? previous, V8AuthenticatedNamespaceRecord? proposed,
        CancellationToken ct = default)
        => RenameAsync(owner, previous, proposed, general: true, replacementSignature: null, ct);

    // Only the compound store uses this entry point. No transaction is opened
    // or committed here; the destination terminal mutation and exact signed
    // move must succeed together under the same authority fence.
    internal Task<V8DescriptorWriteResult> MoveReplacementUnderTransactionAsync(string owner,
        V8FileReplaceProof proof, CancellationToken ct)
        => RenameAsync(owner, proof.Source, proof.Proposed, general: true, proof.Signature, ct);

    private async Task<V8DescriptorWriteResult> RenameAsync(string owner,
        V8AuthenticatedNamespaceRecord? previous, V8AuthenticatedNamespaceRecord? proposed,
        bool general, byte[]? replacementSignature, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || previous is not { Mutation: { } before, EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength,
                Signature.Length: 3309, NameLookupToken.Length: 64 }
            || proposed is not { Mutation: { } after, EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength,
                Signature.Length: 3309, NameLookupToken.Length: 64 }
            || previous.OwnerId != owner || proposed.OwnerId != owner
            || before.DeploymentId == Guid.Empty || before.VolumeId == Guid.Empty || before.KeyEpoch < 1
            || before.NodeId == Guid.Empty || before.FileId is not { } file || file == Guid.Empty
            || !general && (before.ParentNodeId is not null || after.ParentNodeId is not null
                || before.NodeRevision != 1 || after.NodeRevision != 2 || before.ContentGeneration != 1
                || before.PreviousNameSha256 is not null || after.PreviousNameSha256 is not null)
            || general && (before.NodeRevision < 1 || before.NodeRevision >= V8FileNameHistory.MaxReceipts
                || after.NodeRevision != before.NodeRevision + 1 || before.ContentGeneration < 1)
            || before.OperationId == Guid.Empty || after.OperationId == Guid.Empty || after.OperationId == before.OperationId
            || after.ContentGeneration < before.ContentGeneration
            || after.IsReplacement != (replacementSignature is not null)
            || replacementSignature is not null && (!general || replacementSignature.Length != 3309)
            || after.DeploymentId != before.DeploymentId || after.VolumeId != before.VolumeId
            || after.KeyEpoch != before.KeyEpoch || after.NodeId != before.NodeId || after.FileId != file
            // A linked move may change the spelling of its own case-folded
            // name without moving to a different sibling token. Legacy first
            // root renames retain their original distinct-token contract.
            || !general && before.ParentNodeId == after.ParentNodeId && previous.NameLookupToken == proposed.NameLookupToken)
            return V8DescriptorWriteResult.Invalid;

        previous = V8AtomicNamedCreate.Copy(previous);
        proposed = V8AtomicNamedCreate.Copy(proposed);
        if (general && after.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(previous))
            return V8DescriptorWriteResult.Invalid;
        byte[] previousBytes = JsonSerializer.SerializeToUtf8Bytes(previous);
        byte[] proposedBytes = JsonSerializer.SerializeToUtf8Bytes(proposed);
        if (previousBytes.Length > 8192 || proposedBytes.Length > 8192)
            return V8DescriptorWriteResult.Invalid;
        if (db.ChangeTracker.HasChanges() || (db.Database.CurrentTransaction is null) != (replacementSignature is null)
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("An isolated namespace write requires a standalone context.");

        Guid deployment = before.DeploymentId, volume = before.VolumeId;
        int epoch = before.KeyEpoch;
        var files = new V8FileDescriptorStore(db);
        await using var tx = replacementSignature is null ? await db.Database.BeginTransactionAsync(ct) : null;
        var locked = await files.LockCatalogAuthorityAsync(deployment, volume, epoch, owner, ct);
        if (locked != V8DescriptorWriteResult.Written) return locked;
        if (await V8SequentialInitialNameBinding.HasPendingAsync(db, deployment, volume, ct)) return V8DescriptorWriteResult.Conflict;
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
        Guid destinationParent = after.ParentNodeId ?? Guid.Empty;
        var catalog = files.OwnedCatalog(deployment, volume, owner).Where(v => v.KeyEpoch == epoch);
        long? revision = await catalog.Select(v => v.CatalogRevision).SingleOrDefaultAsync(ct);
        if (revision is null || revision < 1 || revision == long.MaxValue) return V8DescriptorWriteResult.Conflict;
        var priorReplay = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(
            r => r.DeploymentId == deployment && r.VolumeId == volume && r.KeyEpoch == epoch
                && r.OperationId == after.OperationId, ct);
        if (priorReplay is not null)
        {
            if (priorReplay.NodeId != before.NodeId || priorReplay.NodeRevision != after.NodeRevision
                || priorReplay.ObservedContentGeneration != after.ContentGeneration
                || !priorReplay.PreviousAuthenticatedName.AsSpan().SequenceEqual(previousBytes)
                || !priorReplay.NewAuthenticatedName.AsSpan().SequenceEqual(proposedBytes)
                || (priorReplay.ReplacementSignature is null) != (replacementSignature is null)
                || replacementSignature is not null && !priorReplay.ReplacementSignature!.AsSpan().SequenceEqual(replacementSignature))
                return V8DescriptorWriteResult.Conflict;
            if (actual is not null)
            {
                if (!CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual), V8AtomicNamedCreate.Digest(proposed)))
                    return V8DescriptorWriteResult.Conflict;
                if (general)
                {
                    var history = await V8FileNameHistory.ReadAsync(db, deployment, volume, before.NodeId, ct);
                    if (V8FileNameHistory.Verify(actual, history, card,
                            Math.Max(actual.Mutation.ContentGeneration, after.ContentGeneration), revision.Value) is null
                        || !await V8FileReplacementHistory.VerifyForFileAsync(db, deployment, volume, epoch, card, history, null, ct))
                        return V8DescriptorWriteResult.Conflict;
                }
                return V8DescriptorWriteResult.AlreadyWritten;
            }
            if (general) return V8DescriptorWriteResult.Conflict; // no general terminal replay until its proof is supported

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

        if (revision.Value >= V8PairedSnapshotVerifier.MaxReceipts || actual is null || !CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual),
                V8AtomicNamedCreate.Digest(previous))
            || await names.AnyAsync(n => n.KeyEpoch != epoch || n.ParentCollisionKey == destinationParent
                && n.NameLookupToken == proposed.NameLookupToken && n.NodeId != before.NodeId, ct))
            return V8DescriptorWriteResult.Conflict;
        V8AuthenticatedNamespaceRecord original = previous;
        if (general)
        {
            var history = await V8FileNameHistory.ReadAsync(db, deployment, volume, before.NodeId, ct);
            if (revision.Value >= V8FileNameHistory.MaxReceipts
                || before.ParentNodeId is not null && !await V8DirectoryParentChain.VerifyAsync(db, before, card, ct)
                || after.ParentNodeId is not null && !await V8DirectoryParentChain.VerifyAsync(db, after, card, ct)
                || V8FileNameHistory.Verify(previous, history, card, after.ContentGeneration, revision.Value) is not { } first
                || !await V8FileReplacementHistory.VerifyForFileAsync(db, deployment, volume, epoch, card, history, null, ct))
                return V8DescriptorWriteResult.Conflict;
            original = first;
            var priorReceipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file);
            if (await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.FileId == file && r.AbandonedCatalogRevision == null
                && !priorReceipts.Any(s => s.SaveId == r.SaveId && s.KeyEpoch == r.KeyEpoch && s.OwnerId == r.OwnerId
                    && s.CompletedGeneration == r.ExpectedGeneration + 1), ct)
                || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                    && r.VolumeId == volume && r.FileId == file && !priorReceipts.Any(s => s.SaveId == r.SaveId
                        && s.KeyEpoch == r.KeyEpoch && s.OwnerId == r.OwnerId && s.CompletedGeneration == r.ExpectedGeneration + 1), ct)
                || await priorReceipts.AnyAsync(r => r.CompletedGeneration == null, ct)
                || await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.KeyEpoch == epoch
                    && r.OperationId == after.OperationId, ct))
                return V8DescriptorWriteResult.Conflict;
        }
        var originalMutation = original.Mutation;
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
                && lineage.SaveId == originalMutation.OperationId && lineage.Generation == 1
                && CryptographicOperations.FixedTimeEquals(lineage.Sha256, V8AtomicNamedCreate.Digest(original))
                && await V8DeltaCommittedStore.ValidateCommittedAsync(db, canonical, new(scope, after.ContentGeneration), pin, ct) is not null;
        }
        else if (general && canonical is not null && V8SequentialMarker.IsNamed(canonical.ObjectManifest)
            && V8SequentialMarker.TryRead(canonical.ObjectManifest, out var save, out _, out _))
        {
            var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.SaveId == save, ct);
            validInitial = receipt is not null && V8InitialNameLineage.TryRead(canonical, out var lineage) && lineage is not null
                && lineage.SaveId == originalMutation.OperationId && lineage.Generation == 1
                && CryptographicOperations.FixedTimeEquals(lineage.Sha256, V8AtomicNamedCreate.Digest(original))
                && await V8SequentialCommittedReadService.ValidateCommittedAsync(db, canonical, receipt,
                    new(scope, after.ContentGeneration), pin, card, ct, allowNamed: true) is not null;
        }
        else
        {
            var descriptor = await files.ReadCommittedOwnAsync(scope, owner, after.ContentGeneration, ct);
            var initial = descriptor?.Manifest;
            validInitial = descriptor is { HasAtomicOwnerProof: true } && initial is not null
                && initial.InitialNameSaveId == originalMutation.OperationId && initial.InitialNameGeneration == 1
                && initial.NamedCreateSha256 is { Length: 32 } initialDigest
                && CryptographicOperations.FixedTimeEquals(initialDigest, V8AtomicNamedCreate.Digest(original));
        }
        if (!validInitial || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
                && r.OwnerId == owner && r.SaveId == originalMutation.OperationId && r.CompletedGeneration == 1
                && r.ExpectedGeneration == 0, ct))
            return V8DescriptorWriteResult.Conflict;

        if (await names.Where(n => n.NodeId == before.NodeId && n.NodeRevision == before.NodeRevision)
                .ExecuteUpdateAsync(u => u.SetProperty(n => n.NodeRevision, after.NodeRevision)
                    .SetProperty(n => n.ParentNodeId, after.ParentNodeId)
                    .SetProperty(n => n.ParentCollisionKey, destinationParent)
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
            PreviousAuthenticatedName = previousBytes, NewAuthenticatedName = proposedBytes,
            ReplacementSignature = replacementSignature
        });
        await db.SaveChangesAsync(ct);
        if (tx is not null) await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }
}
