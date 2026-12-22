using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Trusted stopped-operator prerequisite only. No capability is mapped to normal startup.</summary>
internal static class V8OfflineTerminalUploadAdmissions
{
    internal enum Result { Certified, AlreadyCertified, Refused }

    internal static async Task<Result> CertifyAsync(AppDbContext live, AppDbContext independentlyRestoredPrior,
        IStorageProvider independentlyRestoredPriorObjects, V8ExpectedSnapshot verifiedPrior,
        V8ExpectedSnapshot expectedLive, V8SlotSignerPin independentlyPinnedOwner,
        Guid fileId, Guid saveId, bool operatorConfirmedAllWritersStoppedAndProviderDrained,
        CancellationToken ct = default)
    {
        if (!operatorConfirmedAllWritersStoppedAndProviderDrained || ReferenceEquals(live, independentlyRestoredPrior)
            || live.ChangeTracker.HasChanges() || live.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null || fileId == Guid.Empty || saveId == Guid.Empty
            || verifiedPrior.DeploymentId != expectedLive.DeploymentId || verifiedPrior.VolumeId != expectedLive.VolumeId
            || verifiedPrior.KeyEpoch != expectedLive.KeyEpoch || verifiedPrior.CatalogRevision > expectedLive.CatalogRevision
            || !DistinctIndependentDatabase(live, independentlyRestoredPrior))
            return Result.Refused;

        // Read and verify the trusted caller's independently restored pair before touching live DB.
        var prior = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestoredPrior,
            independentlyRestoredPriorObjects, verifiedPrior, independentlyPinnedOwner, ct);
        if (prior.CatalogRevision != verifiedPrior.CatalogRevision) return Result.Refused;

        await using var tx = await live.Database.BeginTransactionAsync(ct);
        // The same volume row serializes indexed admission/publication. This does not replace
        // the offline contract: provider I/O can outlive DB ownership if writers were not drained.
        var authority = live.V8VolumeAuthorities.Where(v =>
            v.DeploymentId == expectedLive.DeploymentId && v.VolumeId == expectedLive.VolumeId
            && v.OwnerId == independentlyPinnedOwner.UserId && v.KeyEpoch == expectedLive.KeyEpoch
            && !v.IsRetired && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && v.CatalogRevision == expectedLive.CatalogRevision);
        if (await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, v => v.CatalogRevision), ct) != 1)
            return Result.Refused;
        var admission = await live.Set<V8UploadAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(a =>
            a.DeploymentId == expectedLive.DeploymentId && a.VolumeId == expectedLive.VolumeId
            && a.FileId == fileId && a.SaveId == saveId, ct);
        if (admission is null || !admission.IsExpired || admission.OwnerId != independentlyPinnedOwner.UserId
            || admission.KeyEpoch != expectedLive.KeyEpoch || !ValidAnchor(admission))
            return Result.Refused;
        if (await live.Set<V8SaveOperationReceipt>().AnyAsync(r =>
            r.DeploymentId == admission.DeploymentId && r.VolumeId == admission.VolumeId
            && r.FileId == fileId && r.SaveId == saveId, ct))
            return Result.Refused;
        var previous = await live.Set<V8TerminalUploadAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == admission.DeploymentId && r.VolumeId == admission.VolumeId
            && r.FileId == fileId && r.SaveId == saveId, ct);
        if (previous is not null)
            return Matches(previous, admission, independentlyPinnedOwner.UserId, expectedLive)
                ? Result.AlreadyCertified : Result.Refused;

        var marker = new V8TerminalUploadAdmissionRecord
        {
            DeploymentId = admission.DeploymentId, VolumeId = admission.VolumeId, FileId = fileId, SaveId = saveId,
            OwnerId = admission.OwnerId, KeyEpoch = admission.KeyEpoch, ExpectedGeneration = admission.ExpectedGeneration,
            IntentSha256 = admission.IntentSha256.ToArray(), SourceCatalogRevision = expectedLive.CatalogRevision,
            VerifiedPriorCatalogRevision = verifiedPrior.CatalogRevision, CertificateVersion = 1
        };
        live.Add(marker);
        try { await live.SaveChangesAsync(ct); await tx.CommitAsync(ct); }
        finally { live.Entry(marker).State = EntityState.Detached; }
        return Result.Certified;
    }

    internal static async Task<int?> VerifyIndexedAbsenceAsync(AppDbContext db, V8ExpectedSnapshot expected,
        string owner, IReadOnlyList<V8SaveOperationReceipt> complete, CancellationToken ct)
    {
        const int ceiling = 4096;
        var markers = await db.Set<V8TerminalUploadAdmissionRecord>().AsNoTracking()
            .Where(x => x.DeploymentId == expected.DeploymentId && x.VolumeId == expected.VolumeId)
            .Take(ceiling + 1).ToListAsync(ct);
        var admissions = await db.Set<V8UploadAdmissionRecord>().AsNoTracking()
            .Where(x => x.DeploymentId == expected.DeploymentId && x.VolumeId == expected.VolumeId)
            .Take(ceiling + 1).ToListAsync(ct);
        if (markers.Count > ceiling || admissions.Count > ceiling)
            return null;
        var byId = markers.ToDictionary(x => (x.FileId, x.SaveId));
        var completedById = complete.ToDictionary(x => (x.FileId, x.SaveId));
        foreach (var a in admissions)
        {
            bool terminal = byId.Remove((a.FileId, a.SaveId), out var certificate);
            if (completedById.TryGetValue((a.FileId, a.SaveId), out var receipt))
            {
                if (terminal || receipt.OwnerId != a.OwnerId || receipt.KeyEpoch != a.KeyEpoch
                    || receipt.CompletedGeneration != a.ExpectedGeneration + 1)
                    return null;
            }
            else if (!terminal || !Matches(certificate!, a, owner, expected))
                return null;
        }
        if (byId.Count != 0) return null;
        return markers.Count;
    }

    private static bool ValidAnchor(V8UploadAdmissionRecord a) =>
        a.FileId != Guid.Empty && a.SaveId != Guid.Empty && a.OwnerId.Length is > 0 and <= 256
        && a.ExpectedGeneration is >= 0 and < long.MaxValue && a.IntentSha256 is { Length: 32 }
        && a.ChunkCount is >= 1 and <= 4 && a.ChunkLayout.Length == a.ChunkCount * sizeof(int)
        && a.ReservedBytes is >= 1 and <= 4 * 1024 * 1024;

    private static bool Matches(V8TerminalUploadAdmissionRecord r,V8UploadAdmissionRecord a,string owner,V8ExpectedSnapshot expected) =>
        r.CertificateVersion == 1 && ValidAnchor(a) && a.IsExpired && a.OwnerId == owner && r.OwnerId == owner
        && r.KeyEpoch == a.KeyEpoch && a.KeyEpoch == expected.KeyEpoch && r.ExpectedGeneration == a.ExpectedGeneration
        && r.VerifiedPriorCatalogRevision >= 0 && r.VerifiedPriorCatalogRevision <= r.SourceCatalogRevision
        && r.SourceCatalogRevision <= expected.CatalogRevision && r.IntentSha256 is { Length: 32 }
        && CryptographicOperations.FixedTimeEquals(r.IntentSha256, a.IntentSha256);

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
