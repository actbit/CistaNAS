using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal enum V8DescriptorWriteResult { Written, AlreadyWritten, Denied, Conflict, Invalid }
internal sealed record V8FileDescriptor(long Generation, byte[] EncryptedMetadata, V8FileDekRecord Dek, V8StagedObjectManifest? Manifest, V8ConferredFileProof? OwnerProof = null)
{
    internal bool HasAtomicOwnerProof { get; init; }
}

/// <summary>Dormant owner-only V8 catalog. Scope and owner must be obtained from trusted server context.</summary>
internal sealed class V8FileDescriptorStore(AppDbContext db)
{
    internal const int MaxEncryptedMetadataBytes = 65_536;

    // Diagnostics for metadata-only fixtures; never returns staged file references.
    internal async Task<V8FileDescriptor?> ReadMetadataOnlyOwnAsync(V8FileDekContext scope, string authenticatedOwner,
        CancellationToken ct = default)
    {
        if (!ValidScope(scope, authenticatedOwner)) return null;
        var row = await File(scope).AsNoTracking().Where(r => r.KeyEpoch == scope.KeyEpoch && r.ObjectManifest == null
            && r.Volume.OwnerId == authenticatedOwner && !r.Volume.IsRetired
            && r.Volume.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && r.Volume.CatalogRevision.HasValue && r.Volume.OwnerPasswordWrappedGroupKey != null
            && r.Volume.KeyEpoch == scope.KeyEpoch
            && !db.Set<V8NamespaceFileTombstoneRecord>().Any(t => t.DeploymentId == scope.DeploymentId
                && t.VolumeId == scope.VolumeId && t.FileId == scope.FileId)).SingleOrDefaultAsync(ct);
        if (row is null) return null;
        var dek = new V8FileDekRecord(row.DekFormat, row.DeploymentId, row.VolumeId, row.FileId,
            row.KeyEpoch, row.EncodedDek);
        if (!V8FileDekRecords.MatchesForStorage(dek, scope))
            throw new InvalidOperationException("The stored V8 descriptor has invalid key metadata.");
        return new(row.Generation, row.EncryptedMetadata, dek, null);
    }

    // One canonical owner snapshot, not the recipient grant path or metadata-only lookup.
    internal async Task<V8FileDescriptor?> ReadCommittedOwnAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, CancellationToken ct = default)
    {
        if (!ValidScope(scope, authenticatedOwner) || expectedGeneration < 1) return null;
        var candidates = await (
            from file in File(scope).AsNoTracking()
            join authority in OwnedAuthority(scope, authenticatedOwner)
                on new { file.DeploymentId, file.VolumeId } equals new { authority.DeploymentId, authority.VolumeId }
            join receipt in db.Set<V8SaveOperationReceipt>()
                on new { file.DeploymentId, file.VolumeId, file.FileId, CompletedGeneration = (long?)file.Generation }
                equals new { receipt.DeploymentId, receipt.VolumeId, receipt.FileId, receipt.CompletedGeneration }
            where !db.Set<V8NamespaceFileTombstoneRecord>().Any(t => t.DeploymentId == scope.DeploymentId
                && t.VolumeId == scope.VolumeId && t.FileId == scope.FileId)
                && file.KeyEpoch == scope.KeyEpoch && authority.KeyEpoch == scope.KeyEpoch
                && file.Generation == expectedGeneration && file.ObjectManifest != null
                && receipt.OwnerId == authority.OwnerId && receipt.KeyEpoch == scope.KeyEpoch
                && receipt.ExpectedGeneration == expectedGeneration - 1
            select new { File = file, authority.OwnerId, receipt.SaveId, receipt.IntentSha256 }
            ).Take(2).ToListAsync(ct);
        if (candidates.Count != 1) return null;
        var row = candidates[0];
        return V8CommittedDescriptorValidation.Validate(scope, row.OwnerId, expectedGeneration,
            row.File, row.SaveId, row.IntentSha256);
    }

    internal async Task<V8DescriptorWriteResult> StoreOwnerProofAsync(V8FileDekContext scope, long generation,
        string authenticatedOwner, V8ConferredFileProof proof, CancellationToken ct)
    {
        if (!ValidScope(scope, authenticatedOwner) || generation < 1 || proof.Scope != new V8PinnedReadScope(scope, generation)
            || proof.OwnerId != authenticatedOwner || proof.Signature is not { Length: 3309 }
            || proof.EncryptedMetadataSha256 is not { Length: 32 })
            return V8DescriptorWriteResult.Invalid;
        var owned = proof with { Signature = proof.Signature.ToArray(), EncryptedMetadataSha256 = proof.EncryptedMetadataSha256.ToArray() };
        RequireStandalone();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var authority = await LockAuthorityAsync(scope, authenticatedOwner, ct);
        if (authority != V8DescriptorWriteResult.Written) return authority;
        var committed = await ReadCommittedOwnAsync(scope, authenticatedOwner, generation, ct);
        if (committed is null) return V8DescriptorWriteResult.Conflict;
        var row = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == scope.DeploymentId && x.UserId == authenticatedOwner, ct);
        if (row is null) return V8DescriptorWriteResult.Denied;
        var card = new V8ContactIdentityCard(row.DeploymentId, row.UserId, row.SigningPublicKey, row.Fingerprint);
        var enrollment = new V8IdentityEnrollment(card, row.DerivationVersion, row.Salt, row.EnrollmentSignature);
        if (!V8IdentityEnrollmentProof.Verify(enrollment, scope.DeploymentId, authenticatedOwner)
            || V8ConferredFileVerification.VerifyMetadata(owned.Scope, new(authenticatedOwner, row.Fingerprint),
                card, owned, committed.EncryptedMetadata) is null)
            return V8DescriptorWriteResult.Invalid;
        if (committed.OwnerProof is { } prior)
            return prior.Signature.AsSpan().SequenceEqual(owned.Signature)
                ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        int updated = await File(scope).Where(x => x.KeyEpoch == scope.KeyEpoch
            && x.Generation == generation && x.OwnerProofSignature == null)
            .ExecuteUpdateAsync(set => set.SetProperty(x => x.OwnerProofSignature, owned.Signature), ct);
        if (updated != 1) return V8DescriptorWriteResult.Conflict;
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }

    internal Task<V8DescriptorWriteResult> WriteOwnAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, byte[]? encryptedMetadata, V8FileDekRecord? dek, CancellationToken ct = default)
        => WriteCoreAsync(scope, authenticatedOwner, expectedGeneration, encryptedMetadata, dek, null, null, ct);

    // Only called by the staging service after all committed object bytes have been read back and checked.
    internal Task<V8DescriptorWriteResult> PublishVerifiedAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, byte[] encryptedMetadata, V8FileDekRecord dek, V8StagedObjectManifest manifest,
        CancellationToken ct)
    {
        if (!V8StagedObjectManifest.IsValid(manifest) || manifest.HasAnyNameLineage)
            return Task.FromResult(V8DescriptorWriteResult.Invalid);
        byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(manifest);
        if (serialized.Length > 1024) return Task.FromResult(V8DescriptorWriteResult.Invalid);
        var intent = V8SaveOperationIntent.Create(scope, authenticatedOwner, expectedGeneration,
            encryptedMetadata, dek, manifest);
        return WriteCoreAsync(scope, authenticatedOwner, expectedGeneration, encryptedMetadata, dek, serialized, intent, ct);
    }

    internal async Task<V8DescriptorWriteResult> ProbeAdmittedPublicationAsync(V8DurableUploadAdmission admission,
        V8AdmissionPlan plan, string owner, V8StagedObjectManifest manifest, CancellationToken ct)
    {
        if (!ValidScope(plan.Scope, owner) || plan.ExpectedGeneration is < 0 or long.MaxValue)
            return V8DescriptorWriteResult.Invalid;
        RequireStandalone();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var authority = await LockAuthorityAsync(plan.Scope, owner, ct);
        if (authority != V8DescriptorWriteResult.Written) return authority;
        var lineage = await StampAdmittedManifestAsync(plan, manifest, ct);
        if (lineage is null) return V8DescriptorWriteResult.Conflict;
        var intent = V8SaveOperationIntent.Create(plan.Scope, owner, plan.ExpectedGeneration,
            plan.EncryptedMetadata, plan.Dek, lineage, plan.OwnerProof?.Signature);
        var (status, expired) = await CheckAdmittedLockedAsync(admission, plan, lineage, intent, ct);
        if (expired) await tx.CommitAsync(ct);
        if (status != V8DescriptorWriteResult.Written) return status;
        return await CheckWriteOwnAsync(plan.Scope, owner, plan.ExpectedGeneration, ct);
    }

    internal Task<V8DescriptorWriteResult> PublishAdmittedAsync(V8DurableUploadAdmission admission,
        string owner, V8AdmittedObjectStaging.VerifiedObjects verified, CancellationToken ct)
    {
        var plan = verified.Plan;
        return WriteCoreAsync(plan.Scope, owner, plan.ExpectedGeneration, plan.EncryptedMetadata,
            plan.Dek, null, null, ct, new(admission, plan, verified.Manifest));
    }

    // Compute the committed receipt under the same authority lock as the descriptor.
    // The upload plan and supplied object manifest are never a source of inherited lineage.
    private async Task<V8StagedObjectManifest?> StampAdmittedManifestAsync(V8AdmissionPlan plan,
        V8StagedObjectManifest manifest, CancellationToken ct)
    {
        if (manifest.HasAnyNameLineage) return null;
        if (plan.NamespaceRecord is { } named)
            return new V8InitialNameLineage(plan.SaveId, 1, V8AtomicNamedCreate.Digest(named)).Stamp(manifest);
        var current = await File(plan.Scope).AsNoTracking().SingleOrDefaultAsync(ct);
        if (!V8InitialNameLineage.TryRead(current, out var initial)) return null;
        return initial is null ? manifest : initial.Stamp(manifest);
    }

    private sealed record AdmittedPublication(V8DurableUploadAdmission Admission, V8AdmissionPlan Plan,
        V8StagedObjectManifest Manifest);

    private async Task<(V8DescriptorWriteResult Status, bool Expired)> CheckAdmittedLockedAsync(
        V8DurableUploadAdmission admission, V8AdmissionPlan plan, V8StagedObjectManifest manifest,
        V8SaveOperationIntent intent, CancellationToken ct)
    {
        var receipt = await Receipts(intent).AsNoTracking().SingleOrDefaultAsync(ct);
        if (receipt is not null && (!Matches(receipt, intent) || receipt.CompletedGeneration != plan.ExpectedGeneration + 1))
            return (V8DescriptorWriteResult.Conflict, false);
        var checkedAdmission = await admission.CheckPublicationLockedAsync(db, plan, intent.Owner, manifest, receipt is not null, ct);
        return checkedAdmission != V8AdmissionResult.Bound
            ? (V8DescriptorWriteResult.Conflict, checkedAdmission == V8AdmissionResult.Expired)
            : (receipt is null ? V8DescriptorWriteResult.Written : V8DescriptorWriteResult.AlreadyWritten, false);
    }

    private async Task<V8DescriptorWriteResult> WriteCoreAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, byte[]? encryptedMetadata, V8FileDekRecord? dek, byte[]? manifest, V8SaveOperationIntent? intent, CancellationToken ct,
        AdmittedPublication? admitted = null)
    {
        if (!ValidScope(scope, authenticatedOwner) || expectedGeneration is < 0 or long.MaxValue
            || encryptedMetadata is not { Length: >= 1 and <= MaxEncryptedMetadataBytes }
            || dek?.EncodedEnvelope is not { Length: >= 1 and <= 128 })
            return V8DescriptorWriteResult.Invalid;

        encryptedMetadata = (byte[])encryptedMetadata.Clone();
        dek = dek with { EncodedEnvelope = (byte[])dek.EncodedEnvelope.Clone() };
        if (!V8FileDekRecords.MatchesForStorage(dek, scope)) return V8DescriptorWriteResult.Invalid;

        RequireStandalone();

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        // Lock the canonical volume before any read or file mutation (first statement on SQLite).
        // Retirement, authority epoch and other catalog writers all serialize on this same row.
        var authority = await LockAuthorityAsync(scope, authenticatedOwner, ct);
        if (authority != V8DescriptorWriteResult.Written) return authority;
        var current = OwnedAuthority(scope, authenticatedOwner).Where(v => v.KeyEpoch == scope.KeyEpoch);
        if (expectedGeneration == 0 && await V8SequentialInitialNameBinding.HasPendingAsync(db, scope.DeploymentId, scope.VolumeId, ct))
            return V8DescriptorWriteResult.Conflict;

        V8StagedObjectManifest? committedManifest = null;
        if (admitted is not null)
        {
            committedManifest = await StampAdmittedManifestAsync(admitted.Plan, admitted.Manifest, ct);
            if (committedManifest is null) return V8DescriptorWriteResult.Conflict;
            manifest = JsonSerializer.SerializeToUtf8Bytes(committedManifest);
            if (manifest.Length > 1024) return V8DescriptorWriteResult.Invalid;
            intent = V8SaveOperationIntent.Create(scope, authenticatedOwner, expectedGeneration,
                encryptedMetadata, dek, committedManifest, admitted.Plan.OwnerProof?.Signature);
            var (status, expired) = await CheckAdmittedLockedAsync(admitted.Admission, admitted.Plan,
                committedManifest, intent, ct);
            if (expired) await tx.CommitAsync(ct);
            if (status != V8DescriptorWriteResult.Written) return status;
        }
        else if (intent is not null)
        {
            if (await V8DurableUploadAdmission.ExistsAsync(db, intent, ct)) return V8DescriptorWriteResult.Conflict;
            var reservation = await Receipts(intent).AsNoTracking().SingleOrDefaultAsync(ct);
            if (reservation is null || !Matches(reservation, intent)) return V8DescriptorWriteResult.Conflict;
            if (reservation.CompletedGeneration is not null)
                return reservation.CompletedGeneration == expectedGeneration + 1
                    ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        }

        byte[]? ownerSignature = null;
        if (admitted?.Plan.OwnerProof is { } proof)
        {
            if (!await V8AtomicOwnerProof.VerifyAsync(db, admitted.Plan, authenticatedOwner, ct))
                return V8DescriptorWriteResult.Invalid;
            ownerSignature = proof.Signature;
        }

        var namespaceRecord = admitted?.Plan.NamespaceRecord;
        if (namespaceRecord is not null)
        {
            var namespaceStatus = await V8AtomicNamedCreate.CheckAsync(db, admitted!.Plan, authenticatedOwner, ct);
            if (namespaceStatus != V8DescriptorWriteResult.Written) return namespaceStatus;
        }

        var file = File(scope);
        var previous = await file.AsNoTracking().SingleOrDefaultAsync(ct);
        var nextGeneration = expectedGeneration + 1;
        if (previous is not null)
        {
            if (previous.KeyEpoch != scope.KeyEpoch || ((previous.ObjectManifest is null) != (manifest is null)))
                return V8DescriptorWriteResult.Conflict;
            // An exact replay requires the already committed next generation and identical bytes.
            if (intent is null && previous.Generation == nextGeneration && previous.DekFormat == dek.Format
                && (previous.ObjectManifest is null) == (manifest is null)
                && previous.ObjectManifest.AsSpan().SequenceEqual(manifest)
                && previous.EncodedDek.AsSpan().SequenceEqual(dek.EncodedEnvelope)
                && previous.EncryptedMetadata.AsSpan().SequenceEqual(encryptedMetadata))
                return V8DescriptorWriteResult.AlreadyWritten;
            if (previous.Generation != expectedGeneration) return V8DescriptorWriteResult.Conflict;
            if (previous.ObjectManifest is not null)
            {
                // Do not let a legacy writer replace an atomic signed generation, including
                // old reservations. If the prior receipt is inconsistent, refuse any advance.
                var committed = await ReadCommittedOwnAsync(scope, authenticatedOwner, expectedGeneration, ct);
                if (committed is null || (committed.HasAtomicOwnerProof && ownerSignature is null))
                    return V8DescriptorWriteResult.Conflict;
            }

            if (await file.Where(r => r.Generation == expectedGeneration && r.KeyEpoch == scope.KeyEpoch)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.Generation, nextGeneration)
                    .SetProperty(r => r.EncryptedMetadata, encryptedMetadata)
                    .SetProperty(r => r.OwnerProofSignature, ownerSignature)
                    .SetProperty(r => r.DekFormat, dek.Format)
                    .SetProperty(r => r.EncodedDek, dek.EncodedEnvelope)
                    .SetProperty(r => r.ObjectManifest, manifest), ct) != 1)
                return V8DescriptorWriteResult.Conflict;
        }
        else
        {
            if (expectedGeneration != 0 || await db.Set<V8FileDescriptorRecord>().AsNoTracking().CountAsync(f =>
                f.DeploymentId == scope.DeploymentId && f.VolumeId == scope.VolumeId, ct) >= V8PairedSnapshotVerifier.MaxFiles)
                return V8DescriptorWriteResult.Conflict;
            if (manifest is null)
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                    INSERT INTO "V8FileDescriptors"
                        ("DeploymentId", "VolumeId", "FileId", "KeyEpoch", "Generation", "EncryptedMetadata", "DekFormat", "EncodedDek")
                    VALUES ({scope.DeploymentId}, {scope.VolumeId}, {scope.FileId}, {scope.KeyEpoch}, {nextGeneration},
                            {encryptedMetadata}, {dek.Format}, {dek.EncodedEnvelope})
                    """, ct);
            else if (ownerSignature is null)
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8FileDescriptors"
                    ("DeploymentId", "VolumeId", "FileId", "KeyEpoch", "Generation", "EncryptedMetadata", "DekFormat", "EncodedDek", "ObjectManifest")
                VALUES ({scope.DeploymentId}, {scope.VolumeId}, {scope.FileId}, {scope.KeyEpoch}, {nextGeneration},
                        {encryptedMetadata}, {dek.Format}, {dek.EncodedEnvelope}, {manifest})
                """, ct);
            else
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8FileDescriptors"
                    ("DeploymentId", "VolumeId", "FileId", "KeyEpoch", "Generation", "EncryptedMetadata", "DekFormat", "EncodedDek",
                     "ObjectManifest", "OwnerProofSignature", "InitialNameSaveId", "InitialNameGeneration", "InitialNameSha256")
                VALUES ({scope.DeploymentId}, {scope.VolumeId}, {scope.FileId}, {scope.KeyEpoch}, {nextGeneration},
                        {encryptedMetadata}, {dek.Format}, {dek.EncodedEnvelope}, {manifest}, {ownerSignature},
                        {committedManifest?.InitialNameSaveId}, {committedManifest?.InitialNameGeneration},
                        {committedManifest?.NamedCreateSha256})
                """, ct);
        }

        if (namespaceRecord is not null && await V8AtomicNamedCreate.InsertAsync(db, namespaceRecord, ct) != 1)
            return V8DescriptorWriteResult.Conflict;

        if (await current.Where(v => v.CatalogRevision < V8PairedSnapshotVerifier.MaxReceipts)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision + 1), ct) != 1)
            return V8DescriptorWriteResult.Conflict;
        if (intent is not null && admitted is not null)
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8SaveOperationReceipts"
                    ("DeploymentId", "VolumeId", "FileId", "SaveId", "OwnerId", "KeyEpoch", "ExpectedGeneration",
                        "IntentSha256", "CompletedGeneration")
                VALUES ({scope.DeploymentId}, {scope.VolumeId}, {scope.FileId}, {intent.SaveId}, {intent.Owner},
                        {scope.KeyEpoch}, {intent.ExpectedGeneration}, {intent.Sha256}, {nextGeneration})
                """, ct);
        else if (intent is not null && await Receipts(intent).Where(r => r.CompletedGeneration == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.CompletedGeneration, nextGeneration), ct) != 1)
            return V8DescriptorWriteResult.Conflict;
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }

    internal async Task<V8DescriptorWriteResult> ReserveAsync(V8SaveOperationIntent intent, CancellationToken ct)
    {
        var scope = intent.Scope;
        if (!ValidScope(scope, intent.Owner) || intent.SaveId == Guid.Empty || intent.Sha256.Length != 32
            || intent.ExpectedGeneration is < 0 or long.MaxValue)
            return V8DescriptorWriteResult.Invalid;

        RequireStandalone();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var authority = await LockAuthorityAsync(scope, intent.Owner, ct);
        if (authority != V8DescriptorWriteResult.Written) return authority;

        if (await V8DurableUploadAdmission.ExistsAsync(db, intent, ct)) return V8DescriptorWriteResult.Conflict;
        var reservation = await Receipts(intent).AsNoTracking().SingleOrDefaultAsync(ct);
        if (reservation is not null)
        {
            if (!Matches(reservation, intent)) return V8DescriptorWriteResult.Conflict;
            if (reservation.CompletedGeneration is not null)
                return reservation.CompletedGeneration == intent.ExpectedGeneration + 1
                    ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        }
        if (await CheckWriteOwnAsync(scope, intent.Owner, intent.ExpectedGeneration, ct) != V8DescriptorWriteResult.Written)
            return V8DescriptorWriteResult.Conflict;
        if (intent.ExpectedGeneration > 0)
        {
            var prior = await ReadCommittedOwnAsync(scope, intent.Owner, intent.ExpectedGeneration, ct);
            if (prior is null || prior.HasAtomicOwnerProof) return V8DescriptorWriteResult.Conflict;
        }

        if (reservation is null)
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8SaveOperationReceipts"
                    ("DeploymentId", "VolumeId", "FileId", "SaveId", "OwnerId", "KeyEpoch", "ExpectedGeneration", "IntentSha256")
                VALUES ({scope.DeploymentId}, {scope.VolumeId}, {scope.FileId}, {intent.SaveId}, {intent.Owner}, {scope.KeyEpoch},
                        {intent.ExpectedGeneration}, {intent.Sha256})
                """, ct);

        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }

    private async Task<V8DescriptorWriteResult> LockAuthorityAsync(V8FileDekContext scope, string authenticatedOwner,
        CancellationToken ct)
    {
        var authority = await LockCatalogAuthorityAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch,
            authenticatedOwner, ct);
        if (authority != V8DescriptorWriteResult.Written) return authority;
        return await V8RootUnlinkVisibility.ExistsAsync(db, scope, ct)
            || await V8SequentialInitialNameBinding.HasPendingAsync(db, scope.DeploymentId, scope.VolumeId, ct)
            || await V8DeltaCommittedStore.UncompletedOverlay(db, scope).AnyAsync(ct)
            || await V8DeltaCommittedStore.RetainedDrafts(db, scope).AnyAsync(ct)
            || await V8DeltaCommittedStore.RetainedAdmissions(db, scope).AnyAsync(r => !r.Committed, ct)
            ? V8DescriptorWriteResult.Conflict : V8DescriptorWriteResult.Written;
    }

    internal async Task<V8DescriptorWriteResult> LockCatalogAuthorityAsync(Guid deploymentId, Guid volumeId,
        int epoch, string authenticatedOwner, CancellationToken ct)
    {
        var owned = OwnedCatalog(deploymentId, volumeId, authenticatedOwner);
        if (await owned.Where(v => v.KeyEpoch == epoch)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) == 1)
            return V8DescriptorWriteResult.Written;
        return await owned.AnyAsync(ct) ? V8DescriptorWriteResult.Conflict : V8DescriptorWriteResult.Denied;
    }

    private IQueryable<V8VolumeAuthorityRecord> OwnedAuthority(V8FileDekContext scope, string owner)
        => OwnedCatalog(scope.DeploymentId, scope.VolumeId, owner);

    internal IQueryable<V8VolumeAuthorityRecord> OwnedCatalog(Guid deploymentId, Guid volumeId, string owner) =>
        db.V8VolumeAuthorities.Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId
            && v.OwnerId == owner && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision.HasValue && v.OwnerPasswordWrappedGroupKey != null);

    private IQueryable<V8SaveOperationReceipt> Receipts(V8SaveOperationIntent intent) =>
        db.Set<V8SaveOperationReceipt>().Where(r => r.DeploymentId == intent.Scope.DeploymentId
            && r.VolumeId == intent.Scope.VolumeId && r.FileId == intent.Scope.FileId && r.SaveId == intent.SaveId);

    private static bool Matches(V8SaveOperationReceipt receipt, V8SaveOperationIntent intent) =>
        receipt.OwnerId == intent.Owner && receipt.KeyEpoch == intent.Scope.KeyEpoch
        && receipt.ExpectedGeneration == intent.ExpectedGeneration
        && System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(receipt.IntentSha256, intent.Sha256);

    private void RequireStandalone()
    {
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 descriptor writes require a clean, standalone database unit of work.");
    }

    private async Task<V8DescriptorWriteResult> CheckWriteOwnAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, CancellationToken ct)
    {
        if (!ValidScope(scope, authenticatedOwner)) return V8DescriptorWriteResult.Invalid;
        var authority = await db.V8VolumeAuthorities.AsNoTracking().Where(v => v.DeploymentId == scope.DeploymentId
            && v.VolumeId == scope.VolumeId && v.OwnerId == authenticatedOwner && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.OwnerPasswordWrappedGroupKey != null)
            .Select(v => new { v.KeyEpoch, v.CatalogRevision }).SingleOrDefaultAsync(ct);
        if (authority is null || !authority.CatalogRevision.HasValue) return V8DescriptorWriteResult.Denied;
        if (authority.KeyEpoch != scope.KeyEpoch || authority.CatalogRevision == long.MaxValue)
            return V8DescriptorWriteResult.Conflict;
        var existing = await File(scope).AsNoTracking().Select(r => new { r.Generation, r.KeyEpoch, Staged = r.ObjectManifest != null }).SingleOrDefaultAsync(ct);
        return (existing?.Generation ?? 0) == expectedGeneration
            && (existing is null || (existing.Staged && existing.KeyEpoch == scope.KeyEpoch))
            ? V8DescriptorWriteResult.Written : V8DescriptorWriteResult.Conflict;
    }

    private IQueryable<V8FileDescriptorRecord> File(V8FileDekContext scope) =>
        db.Set<V8FileDescriptorRecord>().Where(f => f.DeploymentId == scope.DeploymentId
            && f.VolumeId == scope.VolumeId && f.FileId == scope.FileId);

    private static bool ValidScope(V8FileDekContext scope, string owner) => scope is not null
        && scope.DeploymentId != Guid.Empty && scope.VolumeId != Guid.Empty && scope.FileId != Guid.Empty
        && scope.KeyEpoch > 0 && !string.IsNullOrWhiteSpace(owner) && owner.Length <= 256;
}
