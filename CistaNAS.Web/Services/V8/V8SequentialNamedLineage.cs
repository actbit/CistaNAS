using System.Buffers.Binary;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal static class V8SequentialNamedLineage
{
    internal static async Task<V8ContactIdentityCard?> ReadOwnerCardAsync(AppDbContext db, Guid deployment,
        string owner, CancellationToken ct)
    {
        var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(x =>
            x.DeploymentId == deployment && x.UserId == owner, ct);
        if (identity is null) return null;
        var card = new V8ContactIdentityCard(deployment, owner, identity.SigningPublicKey, identity.Fingerprint);
        return V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt,
            identity.EnrollmentSignature), deployment, owner) ? card : null;
    }

    // Keep the exact original signed name and G1 receipt. The first sequential
    // replacement does not change the name, parent, save ID, or namespace revision.
    internal static async Task<V8AuthenticatedNamespaceRecord?> VerifyInitialAsync(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, V8ContactIdentityCard card, CancellationToken ct)
    {
        var row = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleOrDefaultAsync(x =>
            x.DeploymentId == file.DeploymentId && x.VolumeId == file.VolumeId && x.FileId == file.FileId, ct);
        if (row is null || row.KeyEpoch != file.KeyEpoch || row.NodeRevision != 1
            || row.ParentCollisionKey != (row.ParentNodeId ?? Guid.Empty)
            || await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().AnyAsync(x =>
                x.DeploymentId == file.DeploymentId && x.VolumeId == file.VolumeId && x.NodeId == row.NodeId, ct)
            || V8AtomicNamedCreate.Unpack(row, card.UserId) is not { Mutation: { } m } original
            || m.ContentGeneration != initial.Generation || m.OperationId != initial.SaveId
            || !V8NamespaceRecords.Verify(m, new(card.UserId, card.Fingerprint), card, original)
            || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(original))
            || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch && r.OwnerId == card.UserId && r.SaveId == initial.SaveId
                && r.ExpectedGeneration == 0 && r.CompletedGeneration == initial.Generation, ct))
            return null;
        return original;
    }

    // A bounded second sequential replacement retains its predecessor receipt and
    // verified-ready admission. This is historical metadata evidence, not a
    // substitute for independently restoring the previous generation's objects.
    internal static async Task<bool> VerifyRetainedG2Async(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, string owner, CancellationToken ct)
    {
        if (initial.Generation != 1) return false;
        var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && r.CompletedGeneration == 2).Take(2).ToArrayAsync(ct);
        if (receipts is not [var receipt] || receipt.SaveId == Guid.Empty) return false;
        var prior = await V8SequentialCommitBinding.FindAdmissionAsync(db, file, receipt.SaveId, ct);
        if (prior is not { ReadyCommitSha256: { Length: 32 } readyDigest } || prior.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxPlainLength)
            return false;
        var exact = new V8SequentialReservation(new(file, 2), receipt.SaveId, prior.ExpectedPlaintextLength,
            V8SequentialSavePreparation.PlainChunkLimit);
        return V8SequentialCommitBinding.Matches(prior, exact, owner, readyDigest)
            && V8SequentialCommitBinding.Matches(receipt, exact, owner, BindReceipt(readyDigest, initial));
    }

    // The ready anchor remains the unchanged exact signed descriptor+ordinals
    // digest. A distinct final receipt binds that digest to the retained name lineage.
    internal static byte[] BindReceipt(byte[] readyDigest, V8InitialNameLineage initial)
    {
        Span<byte> input = stackalloc byte[7 + 32 + 16 + 8 + 32];
        "C8NSEQ1"u8.CopyTo(input);
        readyDigest.CopyTo(input[7..39]);
        initial.SaveId.TryWriteBytes(input[39..55], true, out _);
        BinaryPrimitives.WriteInt64BigEndian(input[55..63], initial.Generation);
        initial.Sha256.CopyTo(input[63..]);
        return SHA256.HashData(input);
    }
}
