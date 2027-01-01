using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Only the already admitted StandardLocal host constructs this scope.
/// Each public control mutation locks the exact active database claim in its
/// own transaction before consuming any registry capacity. No claim reset,
/// activation, external stop inference or marker removal is allowed.</summary>
internal sealed class V8StandardLocalControlPlane(V8LocalWriterAdmissionRecord active, LocalStorageProvider legacy, LocalStorageProvider objects)
{
    internal async Task<bool> LockAsync(AppDbContext db, Guid deployment, CancellationToken ct)
    {
        if (!db.Database.IsSqlite() || db.Database.CurrentTransaction is null
            || active.WriterId is null || deployment != active.DeploymentId) return false;
        int locked = await V8StandardLocalEmptyLifecycle.Rows(db).Where(r => r.Key == active.Key
            && r.DeploymentId == active.DeploymentId && r.StorageIdentitySha256 == active.StorageIdentitySha256
            && r.VerifiedOwnerSetSha256 == active.VerifiedOwnerSetSha256 && r.VerifiedCutSha256 == active.VerifiedCutSha256
            && r.WriterId == active.WriterId && r.Revision == active.Revision)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.Revision, r => r.Revision), ct);
        return locked == 1 && await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(legacy, objects,
            V8StandardLocalBindingGate.Encode(active), ct);
    }
}
