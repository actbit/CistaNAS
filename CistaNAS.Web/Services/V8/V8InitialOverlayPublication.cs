using System.Buffers.Binary;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Distinct initial-overlay receipt domain. The exact frozen charge, signed
// name (already bound by the canonical receipt), and retained candidate
// inventory cannot disappear while the distinct G1 marker remains readable.
internal static class V8InitialOverlayPublication
{
    internal sealed record Binding(byte[] Digest, V8InitialOverlayDraftRecord? Draft)
    {
        internal bool IsOverlay => Draft is not null;
    }

    internal static async Task<Binding?> BindAsync(AppDbContext db, V8SequentialReservation request,
        V8SlotSignerPin pin, byte[] namedReceipt, Guid? expectedDraftId, bool completed, CancellationToken ct)
    {
        var file = request.Target.File;
        var draft = await V8InitialOverlayStore.Drafts(db, file.DeploymentId, file.VolumeId)
            .SingleOrDefaultAsync(r => r.FileId == file.FileId, ct);
        if (draft is null) return expectedDraftId is null ? new(namedReceipt, null) : null;
        if (expectedDraftId != draft.DraftId || request.Target.ContentGeneration != 1 || request.InitialName is null || draft.Completed != completed
            || draft.FormatVersion != 1 || draft.KeyEpoch != file.KeyEpoch || draft.SaveId != request.SaveId
            || draft.DraftId == Guid.Empty || draft.DraftId == draft.SaveId || draft.OwnerId != pin.UserId
            || draft.OwnerFingerprint != pin.Fingerprint.ToUpperInvariant() || draft.FrozenPlaintextLength != request.Length
            || draft.MaxPlainLength is <= 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength || request.Length > draft.MaxPlainLength
            || draft.MaxCandidates is < 1 or > V8InitialOverlayPage.MaxRetainedCandidates
            || draft.ReservedCiphertextBytes != V8InitialOverlayWriteLimits.Charge(draft.MaxPlainLength, draft.MaxCandidates)
            || !draft.InitialAuthenticatedName.AsSpan().SequenceEqual(V8SequentialInitialNameBinding.Encode(request))) return null;
        var rows = await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId)
            .Take(draft.MaxCandidates + 1).ToArrayAsync(ct);
        if (rows.Length > draft.MaxCandidates || rows.Any(r => r.DraftId != draft.DraftId || r.SaveId != draft.SaveId
            || r.CandidateId == Guid.Empty || r.CandidateId == r.DraftId || r.CandidateId == r.SaveId
            || r.Ordinal < 0 || (long)r.Ordinal * V8InitialOverlayPage.PlainBytes >= draft.MaxPlainLength
            || r.CiphertextLength != V8InitialOverlayPage.CiphertextBytes || r.CiphertextSha256 is not { Length: 32 })) return null;
        return new(Compute(draft, namedReceipt, rows), draft);
    }

    private static byte[] Compute(V8InitialOverlayDraftRecord draft, byte[] receipt, IReadOnlyCollection<V8InitialOverlayCandidateRecord> rows)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("C8IODR1"u8);
        hash.AppendData(receipt);
        AppendGuid(draft.DraftId);
        AppendGuid(draft.SaveId);
        AppendLong(draft.MaxPlainLength);
        AppendLong(draft.FrozenPlaintextLength!.Value);
        AppendLong(draft.ReservedCiphertextBytes);
        AppendLong(draft.MaxCandidates);
        hash.AppendData(Convert.FromHexString(draft.OwnerFingerprint));
        AppendLong(rows.Count);
        foreach (var row in rows.OrderBy(r => r.CandidateId.ToString("N"), StringComparer.Ordinal))
        {
            AppendGuid(row.CandidateId);
            AppendLong(row.Ordinal);
            AppendLong(row.CiphertextLength);
            hash.AppendData(row.CiphertextSha256);
        }
        return hash.GetHashAndReset();

        void AppendGuid(Guid id)
        {
            Span<byte> bytes = stackalloc byte[16];
            id.TryWriteBytes(bytes, true, out _);
            hash.AppendData(bytes);
        }

        void AppendLong(long value)
        {
            Span<byte> bytes = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(bytes, value);
            hash.AppendData(bytes);
        }
    }

    internal static byte[] BindContinuationReceipt(byte[] namedReceipt, byte[] originalOverlayReceipt)
    {
        if (namedReceipt.Length != 32 || originalOverlayReceipt.Length != 32)
            throw new InvalidDataException("Exact G1 and G2 receipt digests are required.");
        Span<byte> bytes = stackalloc byte[7 + 32 + 32];
        "C8IOG21"u8.CopyTo(bytes);
        namedReceipt.CopyTo(bytes[7..39]);
        originalOverlayReceipt.CopyTo(bytes[39..]);
        return SHA256.HashData(bytes);
    }

    internal static async Task CompleteAsync(AppDbContext db, V8InitialOverlayDraftRecord draft, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null ||
            await db.Set<V8InitialOverlayDraftRecord>().Where(r =>
                r.DeploymentId == draft.DeploymentId && r.VolumeId == draft.VolumeId && r.FileId == draft.FileId
                && r.DraftId == draft.DraftId && r.SaveId == draft.SaveId && !r.Completed
                && r.FrozenPlaintextLength == draft.FrozenPlaintextLength)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.Completed, true), ct) != 1)
            throw new InvalidDataException("The exact frozen initial draft was not atomically marked complete.");
    }

    internal static async Task<bool> VerifyPairDraftsAsync(AppDbContext db, V8ExpectedSnapshot expected, CancellationToken ct)
    {
        var rows = await V8InitialOverlayStore.Drafts(db, expected.DeploymentId, expected.VolumeId)
            .Take(V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots + 1).ToArrayAsync(ct);
        if (rows.Length > V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots) return false;
        foreach (var row in rows)
        {
            if (!row.Completed || row.KeyEpoch != expected.KeyEpoch || row.FrozenPlaintextLength is null) return false;
            var descriptor = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId && r.FileId == row.FileId
                && r.KeyEpoch == expected.KeyEpoch, ct);
            if (descriptor is null || (descriptor.Generation == 1
                ? !V8SequentialMarker.IsOverlayInitial(descriptor.ObjectManifest)
                : descriptor.Generation == 2 ? !V8SequentialMarker.IsOverlayContinuation(descriptor.ObjectManifest)
                : descriptor.Generation < 3 || !V8DeltaMarker.HasOverlayInitial(descriptor.ObjectManifest)))
                return false;
        }
        // Full G1 marker/receipt/body and owner proof are validated by the
        // pinned paired descriptor verifier. Unsigned pairs cannot interpret it.
        return true;
    }
}
