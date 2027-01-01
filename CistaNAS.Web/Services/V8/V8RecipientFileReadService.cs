using System.Data;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Internal recipient reads of current, committed V8 ciphertext only. Never accepts a path,
/// saved read grant, or manifest from the caller. Authority is evaluated at the database snapshot.</summary>
internal sealed class V8RecipientFileReadService(AppDbContext db, IStorageProvider storage)
{
    private sealed record Authorized(V8FileDescriptorRecord File, V8SaveOperationReceipt Receipt,
        V8ContactIdentityCard Owner);

    internal async Task<V8FileDescriptor?> DescribeAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct = default)
    {
        var current = await AuthorizeExactAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
        return current is null ? null : V8CommittedDescriptorValidation.Validate(scope, current.Owner.UserId,
            expectedGeneration, current.File, current.Receipt.SaveId, current.Receipt.IntentSha256);
    }

    internal sealed record CurrentRead(V8FileDescriptor? Legacy, V8SequentialCommitIntent? Sequential, V8DeltaCommitted? Delta = null);

    internal async Task<CurrentRead?> DescribeCurrentAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct = default)
    {
        var current = await AuthorizeExactAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
        if (current is null) return null;
        if (V8DeltaMarker.TryRead(current.File.ObjectManifest, out _, out _, out _))
        {
            var delta = await DescribeNamedDeltaAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
            return delta is null ? null : new(null, null, delta);
        }
        if (V8SequentialMarker.IsNamed(current.File.ObjectManifest))
        {
            // Re-evaluate this one format and all grant/receipt/object coordinates
            // together inside the repeatable snapshot; the first query just chooses the format.
            var sequential = await DescribeNamedSequentialAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
            return sequential is null ? null : new(null, sequential);
        }
        var legacy = V8CommittedDescriptorValidation.Validate(scope, current.Owner.UserId,
            expectedGeneration, current.File, current.Receipt.SaveId, current.Receipt.IntentSha256);
        return legacy is null ? null : new(legacy, null);
    }

    internal Task<V8DeltaCommitted?> DescribeNamedDeltaAsync(V8FileDekContext scope,
        string authenticatedRecipient, Guid slotId, long expectedGeneration, CancellationToken ct = default)
        => V8DeltaCommittedStore.InReadSnapshotAsync<V8DeltaCommitted?>(db, async () =>
        {
            var current = await AuthorizeExactAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
            if (current is null || !V8DeltaMarker.TryRead(current.File.ObjectManifest, out _, out _, out _))
                return null;
            return await V8DeltaCommittedStore.ValidateCommittedAsync(db, current.File, new(scope, expectedGeneration),
                new(current.Owner.UserId, current.Owner.Fingerprint), ct);
        }, ct);

    internal async Task<V8SequentialCommitIntent?> DescribeNamedSequentialAsync(V8FileDekContext scope,
        string authenticatedRecipient, Guid slotId, long expectedGeneration, CancellationToken ct = default)
    {
        // Namespace listing has already opened a single consistent read snapshot.
        if (db.Database.CurrentTransaction is not null)
            return await ReadInSnapshotAsync();
        if (db.Database.IsSqlite() && db.Database.GetDbConnection() is SqliteConnection sqlite)
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                await using var read = sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: true);
                await using var enlisted = await db.Database.UseTransactionAsync(read, ct)
                    ?? throw new InvalidOperationException("Could not enlist sequential recipient read snapshot.");
                var result = await ReadInSnapshotAsync();
                await enlisted.CommitAsync(ct);
                return result;
            }
            finally { await db.Database.CloseConnectionAsync(); }
        }
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        var snapshot = await ReadInSnapshotAsync();
        await tx.CommitAsync(ct);
        return snapshot;

        async Task<V8SequentialCommitIntent?> ReadInSnapshotAsync()
        {
            var current = await AuthorizeExactAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
            if (current is null || !V8SequentialMarker.IsNamed(current.File.ObjectManifest)) return null;
            var pin = new V8SlotSignerPin(current.Owner.UserId, current.Owner.Fingerprint);
            return await V8SequentialCommittedReadService.ValidateCommittedAsync(db, current.File, current.Receipt,
                new(scope, expectedGeneration), pin, current.Owner, ct, allowNamed: true);
        }
    }

    private Task<Authorized?> AuthorizeExactAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct)
        => V8DeltaCommittedStore.InReadSnapshotAsync(db,
            () => AuthorizeExactInSnapshotAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct), ct);

    private async Task<Authorized?> AuthorizeExactInSnapshotAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct)
    {
        if (scope is null || scope.DeploymentId == Guid.Empty || scope.VolumeId == Guid.Empty
            || scope.FileId == Guid.Empty || scope.KeyEpoch < 1 || slotId == Guid.Empty
            || expectedGeneration < 1 || string.IsNullOrWhiteSpace(authenticatedRecipient)
            || authenticatedRecipient.Length > 256)
            return null;

        // The exact grant, file, receipt and both enrollments are selected together.
        // Current and historical policy validation use the SAME repeatable snapshot;
        // no request can pair the grant with a policy from a different commit.
        var candidates = await (
            from file in db.Set<V8FileDescriptorRecord>().AsNoTracking()
            join authority in db.V8VolumeAuthorities
                on new { file.DeploymentId, file.VolumeId } equals new { authority.DeploymentId, authority.VolumeId }
            from slot in db.V8VolumeSlots
            from grant in slot.Volumes
            join owner in db.V8SigningIdentities
                on new { authority.DeploymentId, UserId = authority.OwnerId }
                equals new { owner.DeploymentId, owner.UserId }
            join recipient in db.V8SigningIdentities
                on new { slot.DeploymentId, UserId = slot.RecipientId }
                equals new { recipient.DeploymentId, recipient.UserId }
            join receipt in db.Set<V8SaveOperationReceipt>()
                on new { file.DeploymentId, file.VolumeId, file.FileId, CompletedGeneration = (long?)file.Generation }
                equals new { receipt.DeploymentId, receipt.VolumeId, receipt.FileId, receipt.CompletedGeneration }
            where !db.Set<V8NamespaceFileTombstoneRecord>().Any(t => t.DeploymentId == scope.DeploymentId
                && t.VolumeId == scope.VolumeId && t.FileId == scope.FileId)
                && file.DeploymentId == scope.DeploymentId && file.VolumeId == scope.VolumeId && file.FileId == scope.FileId
                && file.KeyEpoch == scope.KeyEpoch && file.Generation == expectedGeneration && file.ObjectManifest != null
                && authority.KeyEpoch == scope.KeyEpoch && !authority.IsRetired
                && authority.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && authority.CatalogRevision.HasValue
                && authority.OwnerPasswordWrappedGroupKey != null
                && slot.DeploymentId == scope.DeploymentId && slot.SlotId == slotId
                && slot.RecipientId == authenticatedRecipient && grant.VolumeId == scope.VolumeId
                && grant.Epoch == scope.KeyEpoch && !grant.IsRevoked && grant.SignedEnvelope != null
                && grant.OwnerId == authority.OwnerId
                && receipt.OwnerId == authority.OwnerId && receipt.KeyEpoch == scope.KeyEpoch
                && receipt.ExpectedGeneration == expectedGeneration - 1
                && slot.AllowedOwners.Count <= 64
            select new
            {
                File = file, GrantEnvelope = grant.SignedEnvelope!,
                GrantPolicyGeneration = grant.PolicyGeneration,
                Owner = owner, Recipient = recipient,
                Receipt = receipt
            }).Take(2).ToListAsync(ct);

        if (candidates.Count != 1) return null;
        var entry = candidates[0];
        if (entry.GrantEnvelope.Length is < 1 or > 65536) return null;

        try
        {
            var signed = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(entry.GrantEnvelope);
            if (signed?.Attachment is not { } attachment || signed.Signature is not { Length: 3309 }
                || attachment.OwnerId != entry.Owner.UserId || attachment.RecipientId != authenticatedRecipient
                || attachment.SlotPolicySha256 is not { Length: 32 }
                || !V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope))
                return null;

            var owner = Enrollment(entry.Owner);
            var recipient = Enrollment(entry.Recipient);
            if (!V8IdentityEnrollmentProof.Verify(owner, scope.DeploymentId, entry.Owner.UserId)
                || !V8IdentityEnrollmentProof.Verify(recipient, scope.DeploymentId, authenticatedRecipient))
                return null;

            var pinnedRecipient = new V8SlotSignerPin(authenticatedRecipient, recipient.Card.Fingerprint);
            var current = await new V8VolumeSlotRegistry(db).ReadOwnAsync(authenticatedRecipient,
                scope.DeploymentId, slotId, ct);
            if (current is null || !V8SlotPolicyHistoryCodec.VerifyRegistration(current, scope.DeploymentId,
                slotId, pinnedRecipient, recipient.Card.SigningPublicKey)) return null;
            int generation = entry.GrantPolicyGeneration ?? current.Policy.Generation;
            if (attachment.PolicyGeneration != generation || generation < 1 || generation > current.Policy.Generation)
                return null;
            V8ReceiverSlotRegistration? bound = current;
            if (generation != current.Policy.Generation)
            {
                var history = await db.Set<V8SlotPolicyHistoryRecord>().AsNoTracking()
                    .Where(h => h.SlotId == slotId && h.PolicyGeneration == generation
                        && h.Registration.Length <= V8SlotPolicyHistoryCodec.MaxRecordBytes
                        && h.PolicySha256.Length == 32).SingleOrDefaultAsync(ct);
                if (history is null) return null;
                bound = V8SlotPolicyHistoryCodec.DecodeVerified(history, scope.DeploymentId, slotId, generation,
                    attachment.SlotPolicySha256, current, pinnedRecipient, recipient.Card.SigningPublicKey);
            }
            if (bound is null || !V8SlotSignatures.VerifyAttachment(bound.Policy, bound.PolicySignature, pinnedRecipient,
                    recipient.Card.SigningPublicKey, attachment, signed.Signature, owner.Card.SigningPublicKey,
                    bound.SlotEncryptionPublicKey, scope.DeploymentId, slotId, scope.VolumeId, scope.KeyEpoch, generation))
                return null;

            return new(entry.File, entry.Receipt, owner.Card);
        }
        catch (JsonException) { return null; }
        catch (ArgumentException) { return null; }
    }

    internal async Task<V8StagedEncryptedFile?> ReadAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct = default)
    {
        // A caller cannot replay a descriptor through this method; all eligibility is
        // checked again for the requested generation before opening any backend object.
        var descriptor = await DescribeAsync(scope, authenticatedRecipient, slotId, expectedGeneration, ct);
        if (descriptor?.Manifest is not { } manifest) return null;

        var chunks = new byte[manifest.Chunks.Length][];
        foreach (var reference in manifest.Chunks)
            chunks[reference.Ordinal] = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(
                storage, manifest.Key(scope, reference.Ordinal), reference, ct);
        return new(descriptor, chunks);
    }

    private static V8IdentityEnrollment Enrollment(V8SigningIdentityRecord row)
        => new(new(row.DeploymentId, row.UserId, row.SigningPublicKey, row.Fingerprint),
            row.DerivationVersion, row.Salt, row.EnrollmentSignature);
}
