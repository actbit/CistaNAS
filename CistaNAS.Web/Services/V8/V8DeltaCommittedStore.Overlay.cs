using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed partial class V8DeltaCommittedStore
{
    // Reserve each exact candidate before external IO. A second candidate for
    // the same ordinal has a different identity and remains fully charged.
    internal async Task StageOverlayPageAsync(V8DeltaOverlayDeclaration declaration, Stream source,
        CancellationToken ct = default)
    {
        if (!DraftImmutableCreate || !V8DeltaOverlayPage.Valid(declaration))
            throw new InvalidDataException("Invalid overlay declaration.");
        ArgumentNullException.ThrowIfNull(source);
        var c = declaration.Coordinate;
        var file = c.Target.File;
        byte[] hash = Convert.FromHexString(declaration.CiphertextSha256);
        RequireStandalone();
        await using (var tx = await DraftDb.Database.BeginTransactionAsync(ct))
        {
            _ = await LockAsync(file, ct);
            await RequireDraftOwnerAsync(file, ct);
            var baseline = await RequireCurrentBaselineAsync(c.Target, c.BaselineSaveId, null, ct);
            await RequireExactOverlayAsync(c.Target, c.BaselineSaveId, c.SaveId, ct);
            if (await Drafts(file).AnyAsync(ct) || await Admissions(file).AnyAsync(r => !r.Committed || r.SaveId == c.SaveId, ct)
                || await DraftDb.Set<V8SaveOperationReceipt>().AnyAsync(r => r.DeploymentId == file.DeploymentId
                    && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == c.SaveId, ct))
                throw new InvalidDataException("The overlay is frozen or conflicts with a reserved save.");
            var existing = await Overlay(file).AsNoTracking().SingleOrDefaultAsync(r => r.CandidateId == c.CandidateId, ct);
            if (existing is not null)
            {
                if (!MatchesOverlay(existing, declaration, DraftPin) || existing.Completed || existing.AbandonedCatalogRevision != null)
                    throw new InvalidDataException("The overlay candidate already binds different bytes or scope.");
            }
            else
            {
                if (Policy.MaxOverlayCandidates == 0 || baseline.Length > Policy.MaxPlainLength
                    || (long)c.Ordinal * V8DeltaOverlayPage.PlainBytes >= Policy.MaxPlainLength)
                    throw new InvalidDataException("The trusted overlay policy does not authorize this candidate.");
                int retained = await DraftDb.Set<V8DeltaOverlayPageRecord>().CountAsync(r =>
                    r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId, ct);
                if (retained >= Policy.MaxOverlayCandidates)
                    throw new InvalidDataException("The retained overlay candidate quota is exhausted.");
                DraftDb.Add(new V8DeltaOverlayPageRecord
                {
                    DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                    CandidateId = c.CandidateId, SaveId = c.SaveId, BaselineSaveId = c.BaselineSaveId,
                    FormatVersion = 1, KeyEpoch = file.KeyEpoch, ExpectedGeneration = c.Target.ContentGeneration - 1,
                    Ordinal = c.Ordinal, CiphertextLength = V8DeltaOverlayPage.CiphertextBytes,
                    CiphertextSha256 = hash, OwnerId = Owner, OwnerFingerprint = DraftPin.Fingerprint.ToUpperInvariant()
                });
                await DraftDb.SaveChangesAsync(ct);
                DraftDb.ChangeTracker.Clear();
            }
            await tx.CommitAsync(ct);
        }
        byte[] body = new byte[V8DeltaOverlayPage.CiphertextBytes], extra = new byte[1];
        try
        {
            await source.ReadExactlyAsync(body.AsMemory(), ct);
            if (await source.ReadAsync(extra.AsMemory(), ct) != 0
                || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(body), hash))
                throw new InvalidDataException("The candidate body did not match its exact charged declaration.");
            using var input = new MemoryStream(body, writable: false);
            try { _ = await storage.TryCreateImmutableAsync(OverlayKey(c), input, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested
                && ex is IOException or HttpRequestException or Amazon.S3.AmazonS3Exception) { }
            byte[] verified = await ReadOverlayBodyAsync(declaration, ct);
            CryptographicOperations.ZeroMemory(verified);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(extra);
        }
    }

    // Authorized read of an exact candidate, never an ordinary pinned file
    // read. A freeze may follow concurrent validation; the immutable body
    // remains retained and no publication or deletion can change it.
    internal async Task<byte[]> ReadOverlayPageAsync(V8DeltaOverlayDeclaration declaration, CancellationToken ct = default)
    {
        if (!V8DeltaOverlayPage.Valid(declaration)) throw new InvalidDataException("Invalid overlay declaration.");
        var c = declaration.Coordinate;
        await InReadSnapshotAsync(DraftDb, async () =>
        {
            await RequireDraftOwnerAsync(c.Target.File, ct);
            var file = c.Target.File;
            if (!await DraftDb.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == file.DeploymentId
                    && v.VolumeId == file.VolumeId && v.KeyEpoch == file.KeyEpoch && v.OwnerId == Owner && !v.IsRetired, ct)
                || await V8RootUnlinkVisibility.ExistsAsync(DraftDb, file, ct))
                throw new InvalidDataException("The live overlay authority is unavailable.");
            _ = await RequireCurrentBaselineAsync(c.Target, c.BaselineSaveId, null, ct);
            await RequireExactOverlayAsync(c.Target, c.BaselineSaveId, c.SaveId, ct);
            var row = await Overlay(c.Target.File).AsNoTracking().SingleOrDefaultAsync(r => r.CandidateId == c.CandidateId, ct);
            if (row is null || row.Completed || row.AbandonedCatalogRevision != null || !MatchesOverlay(row, declaration, DraftPin))
                throw new InvalidDataException("The exact pending overlay candidate is not available.");
            return true;
        }, ct);
        return await ReadOverlayBodyAsync(declaration, ct);
    }

    private Task<byte[]> ReadOverlayBodyAsync(V8DeltaOverlayDeclaration d, CancellationToken ct)
        => V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, OverlayKey(d.Coordinate),
            new(d.Coordinate.Ordinal, V8DeltaOverlayPage.CiphertextBytes, Convert.FromHexString(d.CiphertextSha256)), ct);

    internal static string OverlayKey(V8DeltaOverlayCoordinate c)
    {
        var f = c.Target.File;
        return FormattableString.Invariant($"v8/delta-overlay/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/{f.KeyEpoch}/{c.SaveId:N}/{c.CandidateId:N}");
    }

    internal static IQueryable<V8DeltaOverlayPageRecord> PendingOverlay(AppDbContext db, V8FileDekContext f)
        => db.Set<V8DeltaOverlayPageRecord>().Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
            && r.FileId == f.FileId && !r.Completed && r.AbandonedCatalogRevision == null);
    internal static IQueryable<V8DeltaOverlayPageRecord> UncompletedOverlay(AppDbContext db, V8FileDekContext f)
        => db.Set<V8DeltaOverlayPageRecord>().Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
            && r.FileId == f.FileId && !r.Completed);
    private IQueryable<V8DeltaOverlayPageRecord> PendingOverlay(V8FileDekContext f) => PendingOverlay(DraftDb, f);
    private IQueryable<V8DeltaOverlayPageRecord> Overlay(V8FileDekContext f)
        => DraftDb.Set<V8DeltaOverlayPageRecord>().Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId
            && r.FileId == f.FileId);

    private async Task<bool> RequireExactOverlayAsync(V8PinnedReadScope target, Guid baseline, Guid save, CancellationToken ct)
    {
        if (await RetainedAdmissions(DraftDb, target.File).AnyAsync(r => r.SaveId == save && r.AbandonedCatalogRevision != null, ct))
            throw new InvalidDataException("The signed save has a retained terminal abandonment marker.");
        if (await RetainedDrafts(DraftDb, target.File).AnyAsync(r => r.SaveId == save && r.AbandonedCatalogRevision != null, ct))
            throw new InvalidDataException("The draft save has a retained terminal abandonment marker.");
        if (await Overlay(target.File).AnyAsync(r => r.SaveId == save && r.AbandonedCatalogRevision != null, ct))
            throw new InvalidDataException("The overlay save has a retained terminal abandonment marker.");
        var pending = await PendingOverlay(target.File).AsNoTracking().Take(V8DeltaOverlayPage.MaxRetainedCandidates + 1).ToArrayAsync(ct);
        if (pending.Length > V8DeltaOverlayPage.MaxRetainedCandidates || pending.Any(row =>
                row.ExpectedGeneration != target.ContentGeneration - 1 || row.KeyEpoch != target.File.KeyEpoch
                || row.BaselineSaveId != baseline || row.SaveId != save || row.OwnerId != Owner
                || !string.Equals(row.OwnerFingerprint, DraftPin.Fingerprint, StringComparison.OrdinalIgnoreCase)
                || !ValidOverlayRow(row)))
            throw new InvalidDataException("Another overlay or inconsistent retained candidate blocks this save.");
        return pending.Length != 0;
    }

    internal static bool ValidOverlayRow(V8DeltaOverlayPageRecord row)
        => row.FormatVersion == 1 && row.CiphertextLength == V8DeltaOverlayPage.CiphertextBytes
            && row.CiphertextSha256 is { Length: 32 } && row.OwnerFingerprint is { Length: 64 }
            && V8DeltaOverlayPage.Valid(new V8DeltaOverlayCoordinate(
                new(new(row.DeploymentId, row.VolumeId, row.FileId, row.KeyEpoch), row.ExpectedGeneration + 1),
                row.BaselineSaveId, row.SaveId, row.CandidateId, row.Ordinal));

    private static bool MatchesOverlay(V8DeltaOverlayPageRecord row, V8DeltaOverlayDeclaration d, V8SlotSignerPin pin)
    {
        var c = d.Coordinate;
        return ValidOverlayRow(row) && row.KeyEpoch == c.Target.File.KeyEpoch && row.ExpectedGeneration == c.Target.ContentGeneration - 1
            && row.SaveId == c.SaveId && row.BaselineSaveId == c.BaselineSaveId && row.Ordinal == c.Ordinal
            && row.CandidateId == c.CandidateId && row.OwnerId == pin.UserId
            && string.Equals(row.OwnerFingerprint, pin.Fingerprint, StringComparison.OrdinalIgnoreCase)
            && CryptographicOperations.FixedTimeEquals(row.CiphertextSha256, Convert.FromHexString(d.CiphertextSha256));
    }
}
