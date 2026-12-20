using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Internal lifecycle writes for newly created V8 volumes, never a V7 upgrade or an HTTP operation.</summary>
internal sealed class V8VolumeAuthorityStore(AppDbContext db)
{
    // Caller is the dedicated V8 lifecycle after committed storage creation. Do not publish
    // an authority for a legacy volume or take the owner ID from an unauthenticated request.
    internal async Task<bool> PublishNewAsync(Guid deploymentId, Guid volumeId, string ownerId,
        CancellationToken ct = default)
    {
        Validate(deploymentId, volumeId, ownerId);
        if (await Query(deploymentId, volumeId).AnyAsync(ct)) return false;

        var row = new V8VolumeAuthorityRecord { DeploymentId = deploymentId, VolumeId = volumeId,
            OwnerId = ownerId, KeyEpoch = 1 };
        db.V8VolumeAuthorities.Add(row);
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException)
        {
            db.Entry(row).State = EntityState.Detached;
            if (await Query(deploymentId, volumeId).AnyAsync(ct)) return false;
            throw;
        }
    }

    internal Task<bool> AdvanceEpochAsync(Guid deploymentId, Guid volumeId, string ownerId,
        int previousEpoch, CancellationToken ct = default) =>
        ChangeAsync(deploymentId, volumeId, ownerId, previousEpoch, retire: false, ct);

    internal Task<bool> RetireAsync(Guid deploymentId, Guid volumeId, string ownerId, int previousEpoch,
        CancellationToken ct = default) =>
        ChangeAsync(deploymentId, volumeId, ownerId, previousEpoch, retire: true, ct);

    private async Task<bool> ChangeAsync(Guid deploymentId, Guid volumeId, string ownerId,
        int previousEpoch, bool retire, CancellationToken ct)
    {
        Validate(deploymentId, volumeId, ownerId);
        if (previousEpoch < 1 || (!retire && previousEpoch == int.MaxValue)) return false;
        var candidate = Query(deploymentId, volumeId).Where(v =>
            !v.IsRetired && v.OwnerId == ownerId && v.KeyEpoch == previousEpoch);
        var changed = retire
            ? await candidate.ExecuteUpdateAsync(u => u.SetProperty(v => v.IsRetired, true), ct)
            : await candidate.ExecuteUpdateAsync(u => u.SetProperty(v => v.KeyEpoch, previousEpoch + 1), ct);
        return changed == 1;
    }

    private IQueryable<V8VolumeAuthorityRecord> Query(Guid deploymentId, Guid volumeId) =>
        db.V8VolumeAuthorities.Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId);

    private static void Validate(Guid deploymentId, Guid volumeId, string ownerId)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || ownerId is not { Length: > 0 and <= 256 })
            throw new ArgumentException("A V8 deployment, volume, and stable owner identity are required.");
    }
}
