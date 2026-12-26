using System.Buffers.Binary;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto;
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
        V8InitialNameLineage initial, V8ContactIdentityCard card, CancellationToken ct, long? allowFirstRenameAtGeneration = null, long? allowTerminalUnlinkAtGeneration = null)
    {
        var row = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleOrDefaultAsync(x =>
            x.DeploymentId == file.DeploymentId && x.VolumeId == file.VolumeId && x.FileId == file.FileId, ct);
        if (row is null)
        {
            // Only the signed offline paired verifier may reconstruct an
            // unlinked file. Ordinary read/write callers never opt into this.
            if (allowTerminalUnlinkAtGeneration is not long unlinkGeneration) return null;
            var tombstone = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleOrDefaultAsync(t =>
                t.DeploymentId == file.DeploymentId && t.VolumeId == file.VolumeId && t.FileId == file.FileId
                && t.KeyEpoch == file.KeyEpoch, ct);
            if (tombstone is null || tombstone.ObservedContentGeneration != unlinkGeneration) return null;
            var terminalRename = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.NodeId == tombstone.NodeId, ct);
            if (V8RootUnlinkVisibility.VerifyOriginal(tombstone, card, terminalRename) is not { } terminal
                || terminal.Mutation.OperationId != initial.SaveId || terminal.Mutation.ContentGeneration != initial.Generation
                || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(terminal))
                || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                    && r.KeyEpoch == file.KeyEpoch && r.OwnerId == card.UserId && r.SaveId == initial.SaveId
                    && r.ExpectedGeneration == 0 && r.CompletedGeneration == initial.Generation, ct))
                return null;
            return terminal;
        }
        if (row.KeyEpoch != file.KeyEpoch || row.ParentCollisionKey != (row.ParentNodeId ?? Guid.Empty)
            || V8AtomicNamedCreate.Unpack(row, card.UserId) is not { } current)
            return null;
        var rename = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(x =>
            x.DeploymentId == file.DeploymentId && x.VolumeId == file.VolumeId && x.NodeId == row.NodeId, ct);
        V8AuthenticatedNamespaceRecord original;
        if (row.NodeRevision == 1 && rename is null) original = current;
        else if (allowFirstRenameAtGeneration is long generation && rename is not null
            && V8RootRenameReadProof.Verify(current, rename, card, generation) is { } prior)
        {
            long? revision = await db.V8VolumeAuthorities.AsNoTracking().Where(v =>
                v.DeploymentId == file.DeploymentId && v.VolumeId == file.VolumeId
                && v.KeyEpoch == file.KeyEpoch && v.OwnerId == card.UserId && !v.IsRetired)
                .Select(v => v.CatalogRevision).SingleOrDefaultAsync(ct);
            if (revision is null || rename.CatalogRevision <= rename.ObservedContentGeneration
                || rename.CatalogRevision > revision.Value) return null;
            original = prior;
        }
        else return null;
        var m = original.Mutation;
        if (m.ContentGeneration != initial.Generation || m.OperationId != initial.SaveId
            || !V8NamespaceRecords.Verify(m, new(card.UserId, card.Fingerprint), card, original)
            || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(original))
            || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch && r.OwnerId == card.UserId && r.SaveId == initial.SaveId
                && r.ExpectedGeneration == 0 && r.CompletedGeneration == initial.Generation, ct))
            return null;
        return original;
    }

    // Explicit private history bound. Total retained ciphertext budget is
    // unchanged; this is not reclamation, an indefinite write quota, or a live
    // backup certificate. The G1 signature/receipt is verified separately.
    internal const int MaxNamedContentGeneration = 8;

    internal static Task<bool> VerifyRetainedG2Async(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, string owner, CancellationToken ct)
        => VerifyRetainedThroughAsync(db, file, initial, owner, 2, ct);

    internal static async Task<bool> VerifyRetainedThroughAsync(AppDbContext db, V8FileDekContext file,
        V8InitialNameLineage initial, string owner, long throughGeneration, CancellationToken ct)
    {
        if (initial.Generation != 1 || throughGeneration is < 1 or > MaxNamedContentGeneration) return false;
        if (throughGeneration == 1) return true;
        int count = checked((int)(throughGeneration - 1));
        var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && r.CompletedGeneration >= 2 && r.CompletedGeneration <= throughGeneration)
            .OrderBy(r => r.CompletedGeneration).Take(count + 1).ToArrayAsync(ct);
        if (receipts.Length != count || receipts.Any(r => r.SaveId == Guid.Empty)
            || receipts.Select(r => r.SaveId).Distinct().Count() != count) return false;
        var saves = receipts.Select(r => r.SaveId).ToArray();
        var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(a =>
            a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId && a.FileId == file.FileId
            && saves.Contains(a.SaveId)).Take(count + 1).ToArrayAsync(ct);
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(a =>
            a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId && a.FileId == file.FileId
            && saves.Contains(a.SaveId)).Take(count * V8SequentialSavePreparation.MaxObjects + 1).ToArrayAsync(ct);
        if (rows.Length != count || ordinals.Length > count * V8SequentialSavePreparation.MaxObjects) return false;
        for (int i = 0; i < count; i++)
        {
            long generation = i + 2;
            var receipt = receipts[i];
            if (receipt.CompletedGeneration != generation || receipt.ExpectedGeneration != generation - 1) return false;
            var prior = rows.SingleOrDefault(a => a.SaveId == receipt.SaveId);
            if (prior is not { ReadyCommitSha256: { Length: 32 } digest }
                || prior.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxPlainLength) return false;
            var exact = new V8SequentialReservation(new(file, generation), receipt.SaveId,
                prior.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit);
            if (!V8SequentialCommitBinding.Matches(prior, exact, owner, digest)
                || !V8SequentialCommitBinding.Matches(receipt, exact, owner, BindReceipt(digest, initial))) return false;
            long bytes = Math.Max(1L, (exact.Length + exact.PlainChunkBytes - 1) / exact.PlainChunkBytes);
            if (prior.ReservedCiphertextBytes != exact.Length + bytes * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize)
                return false;
            var bound = ordinals.Where(a => a.SaveId == receipt.SaveId).OrderBy(a => a.Ordinal).ToArray();
            if (bound.Length != bytes) return false;
            for (int ordinal = 0; ordinal < bound.Length; ordinal++)
            {
                long plain = Math.Min(exact.PlainChunkBytes, exact.Length - (long)ordinal * exact.PlainChunkBytes);
                if (bound[ordinal].Ordinal != ordinal || bound[ordinal].CiphertextSha256 is not { Length: 32 }
                    || bound[ordinal].CiphertextLength != plain + E2eeCrypto.ChunkOverhead
                        + (ordinal == 0 ? E2eeCrypto.SaltSize : 0)) return false;
            }
        }
        return true;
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
