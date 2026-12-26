using System.Data;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Private authenticated view of a versioned committed sequential layout.
/// Not an API, fallback, or ordinary legacy file route.</summary>
internal sealed class V8SequentialCommittedReadService(AppDbContext db)
{
    internal async Task<V8SequentialCommitIntent?> DescribeOwnAsync(V8PinnedReadScope expected,
        V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default)
        => await DescribeCoreAsync(expected, independentlyPinnedOwner, named: false, ct);

    internal Task<V8SequentialCommitIntent?> DescribeNamedOwnAsync(V8PinnedReadScope expected,
        V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct = default)
        => DescribeCoreAsync(expected, independentlyPinnedOwner, named: true, ct);

    // The HTTPS caller's account comes from the existing live login resolver.
    // The owner client independently verifies the signed namespace and requires
    // an exact metadata match before opening this ordinary pinned stream.
    internal async Task<V8SequentialCommitIntent?> DescribeNamedOwnForAccountAsync(V8PinnedReadScope expected,
        string authenticatedOwner, CancellationToken ct = default)
    {
        if (expected is not { ContentGeneration: >= 1, File: { } file }
            || db.Database.CurrentTransaction is not null || db.ChangeTracker.HasChanges()
            || string.IsNullOrWhiteSpace(authenticatedOwner) || authenticatedOwner.Length > 256)
            return null;

        if (db.Database.IsSqlite() && db.Database.GetDbConnection() is SqliteConnection sqlite)
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                await using var read = sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: true);
                await using var enlisted = await db.Database.UseTransactionAsync(read, ct)
                    ?? throw new InvalidOperationException("Could not enlist sequential owner read snapshot.");
                var found = await ReadNamedUnderSnapshotAsync(db, expected, authenticatedOwner, ct);
                await enlisted.CommitAsync(ct);
                return found;
            }
            finally { await db.Database.CloseConnectionAsync(); }
        }
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        var result = await ReadNamedUnderSnapshotAsync(db, expected, authenticatedOwner, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    // Existing short read snapshot or catalog-fenced writer only. This validates
    // the exact current named descriptor using the same owner and lineage checks.
    internal static async Task<V8SequentialCommitIntent?> ReadNamedUnderSnapshotAsync(AppDbContext db,
        V8PinnedReadScope expected, string authenticatedOwner, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null || expected is not { ContentGeneration: >= 1, File: { } file }
            || string.IsNullOrWhiteSpace(authenticatedOwner) || authenticatedOwner.Length > 256) return null;
        var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(f =>
            f.DeploymentId == file.DeploymentId && f.VolumeId == file.VolumeId && f.FileId == file.FileId
            && f.KeyEpoch == file.KeyEpoch && f.Generation == expected.ContentGeneration
            && db.V8VolumeAuthorities.Any(v => v.DeploymentId == file.DeploymentId && v.VolumeId == file.VolumeId
                && v.OwnerId == authenticatedOwner && v.KeyEpoch == file.KeyEpoch && !v.IsRetired
                && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision.HasValue
                && v.OwnerPasswordWrappedGroupKey != null)
            && !db.Set<V8NamespaceFileTombstoneRecord>().Any(t => t.DeploymentId == file.DeploymentId
                && t.VolumeId == file.VolumeId && t.FileId == file.FileId), ct);
        if (row is null || !V8SequentialMarker.IsNamed(row.ObjectManifest)
            || !V8SequentialMarker.TryRead(row.ObjectManifest, out Guid save, out _, out _)) return null;
        var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && r.SaveId == save, ct);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, authenticatedOwner, ct);
        if (receipt is null || card is null) return null;
        return await ValidateCommittedAsync(db, row, receipt, expected, new(authenticatedOwner, card.Fingerprint),
            card, ct, allowNamed: true);
    }

    private async Task<V8SequentialCommitIntent?> DescribeCoreAsync(V8PinnedReadScope expected,
        V8SlotSignerPin independentlyPinnedOwner, bool named, CancellationToken ct)
    {
        if (expected is not { ContentGeneration: >= 1, File: { } file } || !named && expected.ContentGeneration == 1
            || db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null)
            return null;
        string owner = independentlyPinnedOwner.UserId;
        // Short metadata-only snapshot protected by the same authority fence.
        // No object reads occur while this transaction is held.
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var authority = new V8FileDescriptorStore(db);
        if (await authority.LockCatalogAuthorityAsync(file.DeploymentId, file.VolumeId, file.KeyEpoch, owner, ct)
            != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, file, ct))
            return null;
        var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && r.KeyEpoch == file.KeyEpoch && r.Generation == expected.ContentGeneration, ct);
        if (row is null || !V8SequentialMarker.TryRead(row.ObjectManifest, out Guid save, out _, out _)) return null;
        var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save, ct);
        var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.UserId == owner, ct);
        if (receipt is null || identity is null) return null;
        var card = new V8ContactIdentityCard(file.DeploymentId, owner, identity.SigningPublicKey, identity.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
                identity.EnrollmentSignature), file.DeploymentId, owner))
            return null;
        var result = await ValidateCommittedAsync(db, row, receipt, expected, independentlyPinnedOwner, card, ct,
            allowNamed: named);
        await tx.CommitAsync(ct);
        return result;
    }

    /// <summary>Call only after owner authorization (or inside the already isolated
    /// offline paired verifier) with the exact expected independently pinned scope.</summary>
    internal static async Task<V8SequentialCommitIntent?> ValidateCommittedAsync(AppDbContext db,
        V8FileDescriptorRecord row, V8SaveOperationReceipt receipt, V8PinnedReadScope expected,
        V8SlotSignerPin pin, V8ContactIdentityCard card, CancellationToken ct, bool allowNamed = false, bool allowTerminalUnlink = false)
    {
        var file = expected.File;
        bool named = V8SequentialMarker.IsNamed(row.ObjectManifest);
        if (named != allowNamed || named && expected.ContentGeneration > V8SequentialNamedLineage.MaxNamedContentGeneration
            || !V8InitialNameLineage.TryRead(row, out var initial)
            || named != (initial is not null)) return null;
        if (row.DeploymentId != file.DeploymentId || row.VolumeId != file.VolumeId || row.FileId != file.FileId
            || row.KeyEpoch != file.KeyEpoch || row.Generation != expected.ContentGeneration
            || !V8SequentialMarker.TryRead(row.ObjectManifest, out Guid save, out long generation, out byte[] digest)
            || generation != expected.ContentGeneration || receipt.DeploymentId != file.DeploymentId
            || receipt.VolumeId != file.VolumeId || receipt.FileId != file.FileId
            || receipt.SaveId != save || row.OwnerProofSignature is not { Length: 3309 } signature
            || row.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes })
            return null;
        var ready = await V8SequentialCommitBinding.FindAdmissionAsync(db, file, save, ct);
        if (ready is null) return null;
        bool streamingInitial = V8SequentialMarker.IsNamedInitial(row.ObjectManifest);
        bool continuation = V8SequentialMarker.IsNamedContinuation(row.ObjectManifest);
        // The current G2 marker irrevocably declares its streamed initial
        // lineage. Missing or stripped prior rows cannot turn it into legacy G2.
        if (expected.ContentGeneration == 2 && continuation != await V8RetainedInitialStreamProof.ExistsAsync(db, file, ct)) return null;
        if (expected.ContentGeneration == 2 && !V8SequentialMarker.IsOverlayContinuation(row.ObjectManifest)
            && await V8InitialOverlayStore.Drafts(db, file.DeploymentId, file.VolumeId).AnyAsync(r => r.FileId == file.FileId, ct))
            return null;
        var reservedName = V8SequentialInitialNameBinding.Decode(ready.InitialAuthenticatedName);
        if (streamingInitial != (reservedName is not null) || streamingInitial != (ready.InitialAuthenticatedName is not null)) return null;
        var r = new V8SequentialReservation(expected, save, ready.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit, reservedName);
        if (!r.HasValidInitialNameShape || streamingInitial && (initial is null || initial.SaveId != save
                || !V8NamespaceRecords.Verify(reservedName!.Mutation, pin, card, reservedName)
                || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(reservedName)))
            || ready.ReadyCommitSha256 is not { Length: 32 } readyDigest
            || initial is not null && (!streamingInitial && !await V8SequentialNamedLineage.VerifyRetainedThroughAsync(
                    db, file, initial, pin.UserId, r.PreviousGeneration, ct)
                || await V8SequentialNamedLineage.VerifyInitialAsync(db, file, initial, card, ct, allowFirstRenameAtGeneration: generation,
                    allowTerminalUnlinkAtGeneration: allowTerminalUnlink ? generation : null) is null)
            || !V8SequentialCommitBinding.Matches(ready, r, pin.UserId, readyDigest)
            || !V8SequentialCommitBinding.Matches(receipt, r, pin.UserId, digest))
            return null;
        byte[] expectedDigest = initial is null ? readyDigest : V8SequentialNamedLineage.BindReceipt(readyDigest, initial);
        if (streamingInitial)
        {
            var overlay = await V8InitialOverlayPublication.BindAsync(db, r, pin, expectedDigest, ready.InitialOverlayDraftId, completed: true, ct);
            if (overlay is null || overlay.IsOverlay != V8SequentialMarker.IsOverlayInitial(row.ObjectManifest)) return null;
            expectedDigest = overlay.Digest;
        }
        if (continuation)
        {
            if (initial is null) return null;
            var anchor = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, file, initial, pin, card, ct);
            if (anchor is null || anchor.IsOverlay != V8SequentialMarker.IsOverlayContinuation(row.ObjectManifest)) return null;
            if (anchor.Receipt is { } initialReceipt)
                expectedDigest = V8InitialOverlayPublication.BindContinuationReceipt(expectedDigest, initialReceipt);
        }
        if (!CryptographicOperations.FixedTimeEquals(digest, expectedDigest)) return null;
        if (r.Length is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength) return null;
        int count = (int)Math.Max(1, (r.Length + r.PlainChunkBytes - 1L) / r.PlainChunkBytes);
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(x => x.DeploymentId == file.DeploymentId
            && x.VolumeId == file.VolumeId && x.FileId == file.FileId && x.SaveId == save)
            .OrderBy(x => x.Ordinal).Take(count + 1).ToArrayAsync(ct);
        if (ordinals.Length != count
            || ordinals.Any(x => x.CiphertextSha256 is not { Length: 32 }))
            return null;
        var opaque = row.EncryptedMetadata.ToArray();
        var dek = new V8FileDekRecord(row.DekFormat, file.DeploymentId, file.VolumeId, file.FileId,
            file.KeyEpoch, row.EncodedDek);
        var proof = new V8ConferredFileProof(expected, pin.UserId, SHA256.HashData(opaque), signature.ToArray());
        if (V8ConferredFileVerification.VerifyMetadata(expected, pin, card, proof, opaque) is null) return null;
        V8SequentialCommitIntent exact;
        try
        {
            exact = V8SequentialCommitBinding.Snapshot(new(r, dek, opaque, proof,
                ordinals.Select(x => new V8SequentialObject(x.Ordinal, x.CiphertextLength,
                    Convert.ToHexString(x.CiphertextSha256))).ToArray()));
        }
        catch (InvalidDataException) { return null; }
        if (!CryptographicOperations.FixedTimeEquals(V8SequentialCommitBinding.Digest(exact), readyDigest))
            return null;
        return exact;
    }
}
