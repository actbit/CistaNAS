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
            var terminalHistory = await V8FileNameHistory.ReadAsync(db, file.DeploymentId, file.VolumeId, tombstone.NodeId, ct);
            if (!await V8FileReplacementHistory.VerifyForFileAsync(db, file.DeploymentId, file.VolumeId, file.KeyEpoch, card, terminalHistory, tombstone, ct)
                || V8RootUnlinkVisibility.VerifyOriginal(tombstone, card, terminalHistory, out _) is not { } terminal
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
        var history = await V8FileNameHistory.ReadAsync(db, file.DeploymentId, file.VolumeId, row.NodeId, ct);
        if (!await V8FileReplacementHistory.VerifyForFileAsync(db, file.DeploymentId, file.VolumeId, file.KeyEpoch, card, history, null, ct)) return null;
        V8AuthenticatedNamespaceRecord original;
        if (row.NodeRevision == 1 && history.Length == 0) original = current;
        else if (allowFirstRenameAtGeneration is long generation && history.Length > 0)
        {
            long? revision = await db.V8VolumeAuthorities.AsNoTracking().Where(v =>
                v.DeploymentId == file.DeploymentId && v.VolumeId == file.VolumeId
                && v.KeyEpoch == file.KeyEpoch && v.OwnerId == card.UserId && !v.IsRetired)
                .Select(v => v.CatalogRevision).SingleOrDefaultAsync(ct);
            if (revision is null || V8FileNameHistory.Verify(current, history, card, generation, revision.Value) is not { } prior)
                return null;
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

    // The separate initial-root allowance accepts only exact completed G2
    // roots for distinct files. Validate the receipt/name anchors here (a
    // short catalog transaction); the ordinary paired verifier independently
    // validates full signed layouts and actual immutable object bodies.
    internal static async Task<bool> VerifyCompletedInitialRootAnchorsAsync(AppDbContext db,
        V8FileDekContext volume, string owner, IReadOnlyList<V8SequentialAdmissionRecord> rows, CancellationToken ct)
    {
        if (rows.Count > V8SequentialWriteLimits.MaxSupportedInitialNamedRoots
            || rows.Select(r => r.FileId).Distinct().Count() != rows.Count
            || rows.Any(r => r.DeploymentId != volume.DeploymentId || r.VolumeId != volume.VolumeId
                || r.FileId == Guid.Empty || r.OwnerId != owner || r.KeyEpoch != volume.KeyEpoch
                || r.FormatVersion != 1 || r.ExpectedGeneration != 1 || r.SaveId == Guid.Empty
                || r.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
                || r.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(r.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit)
                || r.ReadyCommitSha256 is not { Length: 32 } || r.AbandonedCatalogRevision is not null
                || r.AbandonedPriorRevision is not null || r.AbsenceObservedCatalogRevision is not null
                || r.AbsenceObservedReferenceSetSha256 is not null || r.AdmissionOnlyCreditCatalogRevision is not null
                || r.AdmissionOnlyCreditPriorSetSha256 is not null)
            || rows.Sum(r => r.ReservedCiphertextBytes) > V8SequentialWriteLimits.MaxSupportedRetainedCiphertextBytes)
            return false;
        if (rows.Count == 0) return true;
        var card = await ReadOwnerCardAsync(db, volume.DeploymentId, owner, ct);
        if (card is null) return false;
        foreach (var root in rows)
        {
            var file = new V8FileDekContext(volume.DeploymentId, volume.VolumeId, root.FileId, volume.KeyEpoch);
            var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch, ct);
            if (current is not { Generation: >= 2 } || !V8InitialNameLineage.TryRead(current, out var initial) || initial is null
                || initial.Generation != 1 || await VerifyInitialAsync(db, file, initial, card, ct,
                    allowFirstRenameAtGeneration: current.Generation, allowTerminalUnlinkAtGeneration: current.Generation) is null)
                return false;
            var exact = new V8SequentialReservation(new(file, 2), root.SaveId, root.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit);
            byte[] digest = BindReceipt(root.ReadyCommitSha256!, initial);
            var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == root.SaveId, ct);
            if (!V8SequentialCommitBinding.Matches(receipt, exact, owner, digest)) return false;
            if (current.Generation == 2)
            {
                if (!V8SequentialMarker.IsNamed(current.ObjectManifest)
                    || !V8SequentialMarker.TryRead(current.ObjectManifest, out var save, out var generation, out var markerDigest)
                    || save != root.SaveId || generation != 2 || !CryptographicOperations.FixedTimeEquals(digest, markerDigest))
                    return false;
            }
            else if (!V8DeltaMarker.TryRead(current.ObjectManifest, out _, out var generation, out _) || generation != current.Generation)
                return false;
        }
        return true;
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
        if (!await V8RetainedInitialStreamProof.VerifyIfExistsAsync(db, file, initial, owner, ct)) return false;
        if (throughGeneration == 1) return true;
        byte[]? overlayInitialReceipt = null;
        if (await V8RetainedInitialStreamProof.ExistsAsync(db, file, ct)
            || await V8InitialOverlayStore.Drafts(db, file.DeploymentId, file.VolumeId).AnyAsync(r => r.FileId == file.FileId, ct))
        {
            var card = await ReadOwnerCardAsync(db, file.DeploymentId, owner, ct);
            if (card is null) return false;
            var anchor = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, file, initial,
                new(owner, card.Fingerprint), card, ct);
            if (anchor is null) return false;
            overlayInitialReceipt = anchor.Receipt;
        }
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
        if (rows.Length != count) return false;
        for (int i = 0; i < count; i++)
        {
            long generation = i + 2;
            var receipt = receipts[i];
            if (receipt.CompletedGeneration != generation || receipt.ExpectedGeneration != generation - 1) return false;
            var prior = rows.SingleOrDefault(a => a.SaveId == receipt.SaveId);
            if (prior is not { ReadyCommitSha256: { Length: 32 } digest }
                || prior.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength) return false;
            var exact = new V8SequentialReservation(new(file, generation), receipt.SaveId,
                prior.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit);
            byte[] namedReceipt = BindReceipt(digest, initial);
            if (generation == 2 && overlayInitialReceipt is not null)
                namedReceipt = V8InitialOverlayPublication.BindContinuationReceipt(namedReceipt, overlayInitialReceipt);
            if (!V8SequentialCommitBinding.Matches(prior, exact, owner, digest)
                || !V8SequentialCommitBinding.Matches(receipt, exact, owner, namedReceipt)) return false;
            long bytes = Math.Max(1L, (exact.Length + exact.PlainChunkBytes - 1) / exact.PlainChunkBytes);
            if (prior.ReservedCiphertextBytes != exact.Length + bytes * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize)
                return false;
            // Keep at most one exact historical manifest in RAM, not a list
            // proportional to the number of retained large generations.
            var bound = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(a =>
                a.DeploymentId == file.DeploymentId && a.VolumeId == file.VolumeId && a.FileId == file.FileId
                && a.SaveId == receipt.SaveId).OrderBy(a => a.Ordinal).Take(checked((int)bytes + 1)).ToArrayAsync(ct);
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
