using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Stopped, trusted-operator prerequisite. All writers and provider I/O must be
/// drained and kept stopped around this cell. Does not delete, credit, or publish anything.</summary>
internal static class V8OfflineSequentialAbandonment
{
    internal enum Result { Certified, AlreadyCertified, Refused }

    internal static async Task<Result> CertifyAsync(AppDbContext live, AppDbContext independentlyRestoredPrior,
        IStorageProvider independentlyRestoredPriorObjects, V8ExpectedSnapshot verifiedPrior,
        V8ExpectedSnapshot expectedLive, V8SlotSignerPin independentlyPinnedOwner, V8SequentialReservation request,
        bool operatorConfirmedAllWritersStoppedAndProviderDrained, CancellationToken ct = default)
    {
        var file = request.Target.File;
        if (!operatorConfirmedAllWritersStoppedAndProviderDrained || ReferenceEquals(live, independentlyRestoredPrior)
            || live.ChangeTracker.HasChanges() || live.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null || file.FileId == Guid.Empty || request.SaveId == Guid.Empty
            || file.DeploymentId != expectedLive.DeploymentId || file.VolumeId != expectedLive.VolumeId
            || file.KeyEpoch != expectedLive.KeyEpoch || request.PlainChunkBytes != V8SequentialSavePreparation.PlainChunkLimit
            || verifiedPrior.DeploymentId != expectedLive.DeploymentId || verifiedPrior.VolumeId != expectedLive.VolumeId
            || verifiedPrior.KeyEpoch != expectedLive.KeyEpoch || verifiedPrior.CatalogRevision > expectedLive.CatalogRevision
            || !DistinctIndependentDatabase(live, independentlyRestoredPrior))
            return Result.Refused;
        var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredPrior,
            independentlyRestoredPriorObjects, verifiedPrior, independentlyPinnedOwner, ct);
        if (prior.CatalogRevision != verifiedPrior.CatalogRevision) return Result.Refused;

        await using var tx = await live.Database.BeginTransactionAsync(ct);
        var authority = live.V8VolumeAuthorities.Where(v => v.DeploymentId == expectedLive.DeploymentId
            && v.VolumeId == expectedLive.VolumeId && v.OwnerId == independentlyPinnedOwner.UserId
            && v.KeyEpoch == expectedLive.KeyEpoch && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == expectedLive.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return Result.Refused;
        var rows = live.Set<V8SequentialAdmissionRecord>().Where(a => a.DeploymentId == file.DeploymentId
            && a.VolumeId == file.VolumeId && a.FileId == file.FileId && a.SaveId == request.SaveId);
        var row = await rows.AsNoTracking().SingleOrDefaultAsync(ct);
        if (row is null || !ValidAnchor(row, independentlyPinnedOwner.UserId, expectedLive)
            || row.ExpectedPlaintextLength != request.Length || row.ExpectedGeneration != request.PreviousGeneration
            || row.ReadyCommitSha256 is not null
            || await live.Set<V8SaveOperationReceipt>().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.SaveId == request.SaveId, ct))
            return Result.Refused;
        if (row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null)
            return IsCertified(row, expectedLive) ? Result.AlreadyCertified : Result.Refused;
        if (await rows.Where(a => a.ReadyCommitSha256 == null
                && a.AbandonedCatalogRevision == null && a.AbandonedPriorRevision == null)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.AbandonedCatalogRevision, expectedLive.CatalogRevision)
                .SetProperty(a => a.AbandonedPriorRevision, verifiedPrior.CatalogRevision), ct) != 1)
            return Result.Refused;
        await tx.CommitAsync(ct);
        return Result.Certified;
    }

    internal static async Task<bool> VerifySequentialStateAsync(AppDbContext db, V8ExpectedSnapshot expected,
        string owner, IReadOnlyList<V8SaveOperationReceipt> receipts, CancellationToken ct)
    {
        // Preserve the original two-row rule except for the explicitly bounded
        // consecutive named lineage. All retained reservations are still charged.
        var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
            .OrderBy(a => a.ExpectedGeneration).Take(V8SequentialNamedLineage.MaxNamedContentGeneration).ToListAsync(ct);
        if (rows.Count >= V8SequentialNamedLineage.MaxNamedContentGeneration) return false;
        if (rows.Count > 2)
        {
            Guid file = rows[0].FileId;
            if (rows.Where((a, index) => a.FileId != file || a.ExpectedGeneration != index + 1L).Any()
                || rows.Sum(a => a.ReservedCiphertextBytes) > V8SequentialStagingService.MaxReservedBytesPerVolume
                || rows.Take(rows.Count - 1).Any(a => a.AbandonedCatalogRevision is not null || a.AbandonedPriorRevision is not null))
                return false;
            long generation = rows[^1].AbandonedCatalogRevision is null ? rows.Count + 1L : rows.Count;
            var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId && r.FileId == file
                && r.KeyEpoch == expected.KeyEpoch && r.Generation == generation, ct);
            // Full signed lineage and current body verification follows in the
            // paired verifier; this check binds the retained history bound to
            // its one current named descriptor rather than arbitrary rows.
            if (current is null || !V8SequentialMarker.IsNamed(current.ObjectManifest)) return false;
        }
        foreach (var row in rows)
        {
            if (!ValidAnchor(row, owner, expected)) return false;
            var receipt = receipts.SingleOrDefault(r => r.FileId == row.FileId && r.SaveId == row.SaveId);
            if (row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null)
            {
                if (!IsCertified(row, expected) || receipt is not null) return false;
            }
            else if (row.ReadyCommitSha256 is not { Length: 32 } || receipt is null
                || receipt.OwnerId != row.OwnerId || receipt.KeyEpoch != row.KeyEpoch
                || receipt.ExpectedGeneration != row.ExpectedGeneration
                || receipt.CompletedGeneration != row.ExpectedGeneration + 1)
                return false;
        }
        return true;
    }

    private static bool IsCertified(V8SequentialAdmissionRecord row, V8ExpectedSnapshot expected)
        => row.ReadyCommitSha256 is null && row.AbandonedCatalogRevision is long cut
            && row.AbandonedPriorRevision is long prior && prior >= 0 && prior <= cut && cut <= expected.CatalogRevision;

    private static bool ValidAnchor(V8SequentialAdmissionRecord row, string owner, V8ExpectedSnapshot expected)
    {
        if (row.FormatVersion != 1 || row.FileId == Guid.Empty || row.SaveId == Guid.Empty || row.OwnerId != owner
            || row.KeyEpoch != expected.KeyEpoch || row.ExpectedGeneration is < 0 or long.MaxValue
            || row.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxPlainLength) return false;
        int chunk = V8SequentialSavePreparation.PlainChunkLimit;
        long count = Math.Max(1L, (row.ExpectedPlaintextLength + chunk - 1) / chunk);
        return row.ReservedCiphertextBytes == row.ExpectedPlaintextLength + count * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize;
    }

    private static bool DistinctIndependentDatabase(AppDbContext live, AppDbContext prior)
    {
        if (live.Database.ProviderName != prior.Database.ProviderName) return false;
        var a = live.Database.GetDbConnection();
        var b = prior.Database.GetDbConnection();
        if (ReferenceEquals(a, b)) return false;
        if (live.Database.IsSqlite())
        {
            if (!Path.IsPathFullyQualified(a.DataSource) || !Path.IsPathFullyQualified(b.DataSource)) return false;
            var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            return !comparer.Equals(Path.GetFullPath(a.DataSource), Path.GetFullPath(b.DataSource))
                && File.Exists(a.DataSource) && File.Exists(b.DataSource)
                && new FileInfo(a.DataSource).LinkTarget is null && new FileInfo(b.DataSource).LinkTarget is null;
        }
        return live.Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL"
            && !string.IsNullOrWhiteSpace(a.Database) && !string.IsNullOrWhiteSpace(b.Database)
            && !string.Equals(a.Database, b.Database, StringComparison.Ordinal);
    }
}
