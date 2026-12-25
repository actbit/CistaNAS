using System.Data;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Short, version-checked canonical membership transaction. The caller
/// prepares the encrypted target wrap from the exact owner row outside this
/// transaction. No legacy header write, key or password crosses the DB boundary.</summary>
internal sealed class ServerVolumePasswordWrapMembership(IServiceScopeFactory scopes)
{
    internal async Task<bool> PublishAsync(Guid volumeId, string ownerId, Guid ownerVersion,
        string targetId, string targetUsername, Guid? targetVersion, byte[]? newWrap, CancellationToken ct)
    {
        if (volumeId == Guid.Empty || ownerVersion == Guid.Empty || targetId == ownerId
            || string.IsNullOrWhiteSpace(ownerId) || string.IsNullOrWhiteSpace(targetId)
            || string.IsNullOrWhiteSpace(targetUsername) || targetVersion == Guid.Empty)
            return false;
        if (newWrap is not null)
            _ = ServerVolumePasswordWrapPreparation.ReadCurrent(newWrap, targetUsername);

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        if (!await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking().AnyAsync(m => m.VolumeId == volumeId && m.LifecycleState == ServerVolumePasswordWrapImportMarker.Active
                && m.OwnerAccountId == ownerId && m.Revision != Guid.Empty && m.VolumeName != null, ct)
            || !await db.Users.AsNoTracking().AnyAsync(u => u.Id == targetId && u.UserName == targetUsername, ct))
            return false;
        var rows = db.Set<ServerVolumePasswordWrapRecord>().Where(r => r.VolumeId == volumeId);
        var owner = await rows.AsNoTracking().SingleOrDefaultAsync(r => r.AccountId == ownerId, ct);
        if (owner?.Version != ownerVersion) return false;
        var target = await rows.SingleOrDefaultAsync(r => r.AccountId == targetId, ct);
        if (target?.Version != targetVersion) return false;

        if (newWrap is null)
        {
            if (target is not null) db.Remove(target);
        }
        else if (target is null)
            db.Add(new ServerVolumePasswordWrapRecord
            {
                VolumeId = volumeId, AccountId = targetId, Version = Guid.NewGuid(), EncodedWrap = newWrap.ToArray()
            });
        else
        {
            target.Version = Guid.NewGuid();
            target.EncodedWrap = newWrap.ToArray();
        }
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return true;
    }
}
