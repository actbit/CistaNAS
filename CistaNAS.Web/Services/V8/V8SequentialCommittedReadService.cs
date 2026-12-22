using System.Security.Cryptography;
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
    {
        if (expected is not { ContentGeneration: >= 2, File: { } file }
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
        var result = await ValidateCommittedAsync(db, row, receipt, expected, independentlyPinnedOwner, card, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    /// <summary>Call only after owner authorization (or inside the already isolated
    /// offline paired verifier) with the exact expected independently pinned scope.</summary>
    internal static async Task<V8SequentialCommitIntent?> ValidateCommittedAsync(AppDbContext db,
        V8FileDescriptorRecord row, V8SaveOperationReceipt receipt, V8PinnedReadScope expected,
        V8SlotSignerPin pin, V8ContactIdentityCard card, CancellationToken ct)
    {
        var file = expected.File;
        if (row.DeploymentId != file.DeploymentId || row.VolumeId != file.VolumeId || row.FileId != file.FileId
            || row.KeyEpoch != file.KeyEpoch || row.Generation != expected.ContentGeneration
            || row.InitialNameSaveId is not null || row.InitialNameGeneration is not null || row.InitialNameSha256 is not null
            || !V8SequentialMarker.TryRead(row.ObjectManifest, out Guid save, out long generation, out byte[] digest)
            || generation != expected.ContentGeneration || receipt.DeploymentId != file.DeploymentId
            || receipt.VolumeId != file.VolumeId || receipt.FileId != file.FileId
            || receipt.SaveId != save || row.OwnerProofSignature is not { Length: 3309 } signature
            || row.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes })
            return null;
        var ready = await V8SequentialCommitBinding.FindAdmissionAsync(db, file, save, ct);
        if (ready is null) return null;
        var r = new V8SequentialReservation(expected, save, ready.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit);
        if (!V8SequentialCommitBinding.Matches(ready, r, pin.UserId, digest)
            || !V8SequentialCommitBinding.Matches(receipt, r, pin.UserId, digest))
            return null;
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(x => x.DeploymentId == file.DeploymentId
            && x.VolumeId == file.VolumeId && x.FileId == file.FileId && x.SaveId == save)
            .OrderBy(x => x.Ordinal).Take(V8SequentialSavePreparation.MaxObjects + 1).ToArrayAsync(ct);
        long count = Math.Max(1, (r.Length + r.PlainChunkBytes - 1L) / r.PlainChunkBytes);
        if (r.Length is < 0 or > V8SequentialSavePreparation.MaxPlainLength || ordinals.Length != count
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
        if (!CryptographicOperations.FixedTimeEquals(V8SequentialCommitBinding.Digest(exact), digest))
            return null;
        return exact;
    }
}
