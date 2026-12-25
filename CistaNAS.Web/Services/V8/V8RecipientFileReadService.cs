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

    private async Task<Authorized?> AuthorizeExactAsync(V8FileDekContext scope, string authenticatedRecipient,
        Guid slotId, long expectedGeneration, CancellationToken ct)
    {
        if (scope is null || scope.DeploymentId == Guid.Empty || scope.VolumeId == Guid.Empty
            || scope.FileId == Guid.Empty || scope.KeyEpoch < 1 || slotId == Guid.Empty
            || expectedGeneration < 1 || string.IsNullOrWhiteSpace(authenticatedRecipient)
            || authenticatedRecipient.Length > 256)
            return null;

        // One statement: no separately loaded grant or current descriptor can be mixed
        // with a different policy, epoch or save. The bounded flat projection also avoids
        // split-query snapshots when materializing the recipient's signed owner roster.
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
            from member in slot.AllowedOwners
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
                && slot.AllowedOwners.Any(m => m.OwnerId == authority.OwnerId && m.SigningFingerprint == owner.Fingerprint)
            select new
            {
                File = file, GrantEnvelope = grant.SignedEnvelope!,
                slot.PolicySignature, slot.PolicyGeneration, slot.MaxVolumes, slot.Salt, slot.DerivationVersion,
                SlotPublicKey = slot.PublicKey, SlotFingerprint = slot.PublicKeyFingerprint,
                Owner = owner, Recipient = recipient, Member = member,
                Receipt = receipt
            }).Take(65).ToListAsync(ct);

        if (candidates.Count is < 1 or > 64) return null;
        var entry = candidates[0];
        if (entry.GrantEnvelope.Length is < 1 or > 65536
            || entry.SlotFingerprint is not { Length: 64 } || !entry.SlotFingerprint.All(Uri.IsHexDigit)
            || candidates.Any(row => row.Receipt.SaveId != entry.Receipt.SaveId))
            return null;

        var members = candidates.Select(c => new V8SignedUserSetEntry(c.Member.OwnerId, c.Member.SigningFingerprint,
            c.Member.EntrySignature)).ToArray();
        if (members.Select(m => m.UserId).Distinct(StringComparer.Ordinal).Count() != members.Length)
            return null;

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
            var policy = new V8SlotPolicy(scope.DeploymentId, slotId, authenticatedRecipient,
                Convert.FromHexString(entry.SlotFingerprint), entry.Salt, entry.DerivationVersion,
                entry.MaxVolumes, entry.PolicyGeneration, members.Select(m => new V8SlotSignerPin(m.UserId, m.Fingerprint)).ToArray());
            if (!V8SlotSignatures.VerifyAttachment(policy, entry.PolicySignature, pinnedRecipient,
                    recipient.Card.SigningPublicKey, attachment, signed.Signature, owner.Card.SigningPublicKey,
                    entry.SlotPublicKey, scope.DeploymentId, slotId, scope.VolumeId, scope.KeyEpoch, entry.PolicyGeneration)
                || members.Any(m => !V8SlotSignatures.VerifyUserSetEntry(policy, m, pinnedRecipient, recipient.Card.SigningPublicKey)))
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
