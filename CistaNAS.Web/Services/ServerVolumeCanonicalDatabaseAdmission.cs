using System.Data;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Non-expiring database admission for a verified stopped candidate.
/// This is one part of the serving fence, not an independently sufficient
/// storage fence. It cannot activate ordinary serving by itself.</summary>
internal sealed class ServerVolumeCanonicalDatabaseAdmission(IServiceScopeFactory scopes)
{
    internal sealed record Binding(Guid DeploymentId, string StorageIdentitySha256);
    internal sealed record Claim(Guid DeploymentId, Guid WriterId, Guid Revision);

    internal static async Task<Binding> PrepareAsync(AppDbContext retainedDb, IStorageProvider retained,
        AppDbContext candidateDb, IStorageProvider candidate, bool stoppedAndRetained, CancellationToken ct)
    {
        var report = await ServerVolumeCanonicalPairVerifier.VerifyAsync(retainedDb, retained,
            candidateDb, candidate, stoppedAndRetained, ct);
        if (await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(retainedDb, retained, ct) != report.Volumes
            || await ServerVolumeCanonicalPairVerifier.ValidateCanonicalServingStateAsync(candidateDb, candidate, ct) != report.Volumes)
            throw new InvalidDataException("The independent canonical pair differs from its ready inventory.");
        if (await retainedDb.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(ct))
            throw new InvalidDataException("An already bound deployment requires explicit verified recovery, not a fresh binding.");
        string identity = StorageIdentityDigest(candidate);
        await using var tx = await candidateDb.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        if (await candidateDb.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync(ct))
            throw new InvalidDataException("The candidate already has canonical deployment history.");
        var state = new ServerVolumeCanonicalDeploymentRecord
        {
            Key = ServerVolumeCanonicalDeploymentRecord.PrimaryKey,
            DeploymentId = Guid.NewGuid(), Revision = Guid.NewGuid(),
            StorageIdentitySha256 = identity,
            VerifiedAuthoritySha256 = report.AuthoritySha256,
            VerifiedObjectSetSha256 = report.ObjectSetSha256
        };
        candidateDb.Add(state);
        await candidateDb.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return new(state.DeploymentId, identity);
    }

    internal async Task<Claim?> TryAcquireAsync(Guid deploymentId, IStorageProvider storage, CancellationToken ct)
    {
        if (deploymentId == Guid.Empty) return null;
        string identity = StorageIdentityDigest(storage);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var rows = db.Set<ServerVolumeCanonicalDeploymentRecord>();
        var all = await rows.AsNoTracking().Take(2).ToArrayAsync(ct);
        if (all.Length != 1) return null;
        var state = all[0];
        if (state.Key != ServerVolumeCanonicalDeploymentRecord.PrimaryKey
            || state.DeploymentId != deploymentId || state.StorageIdentitySha256 != identity
            || state.WriterId is not null || state.Revision == Guid.Empty
            || !IsDigest(state.VerifiedAuthoritySha256) || !IsDigest(state.VerifiedObjectSetSha256))
            return null;
        Guid writer = Guid.NewGuid(), revision = Guid.NewGuid();
        int updated = await rows.Where(x => x.Key == state.Key && x.DeploymentId == deploymentId
            && x.StorageIdentitySha256 == identity && x.Revision == state.Revision && x.WriterId == null)
            .ExecuteUpdateAsync(set => set.SetProperty(x => x.WriterId, (Guid?)writer)
                .SetProperty(x => x.Revision, revision), ct);
        return updated == 1 ? new(deploymentId, writer, revision) : null;
    }

    // No timeout, heartbeat takeover, IDisposable release or crash reset.
    // Only the exact claim after callers have actually stopped/drained every
    // writer may be released. Unknown outcome leaves the deployment blocked.
    internal async Task<bool> ReleaseAsync(Claim claim, bool writersDrained, CancellationToken ct)
    {
        if (!writersDrained || claim.DeploymentId == Guid.Empty || claim.WriterId == Guid.Empty
            || claim.Revision == Guid.Empty) return false;
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        Guid next = Guid.NewGuid();
        return await db.Set<ServerVolumeCanonicalDeploymentRecord>()
            .Where(x => x.Key == ServerVolumeCanonicalDeploymentRecord.PrimaryKey
                && x.DeploymentId == claim.DeploymentId && x.WriterId == claim.WriterId && x.Revision == claim.Revision)
            .ExecuteUpdateAsync(set => set.SetProperty(x => x.WriterId, (Guid?)null)
                .SetProperty(x => x.Revision, next), ct) == 1;
    }

    internal static bool IsDigest(string value) => value.Length == 64
        && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');

    internal static string StorageIdentityDigest(IStorageProvider storage)
    {
        if (string.IsNullOrWhiteSpace(storage.RecoveryIdentity))
            throw new InvalidDataException("The candidate storage binding is unavailable.");
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(storage.RecoveryIdentity)));
    }
}
