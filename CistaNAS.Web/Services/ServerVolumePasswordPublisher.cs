using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>
/// Commits Identity and the complete set of already-authoritative server-volume
/// wraps together. A caller must independently establish canonical coverage before
/// invoking this service. This component does not import or fall back to volume.json.
/// </summary>
internal sealed class ServerVolumePasswordPublisher(IServiceScopeFactory scopes)
{
    internal sealed record Replacement(Guid VolumeId, Guid ExpectedVersion, byte[] EncodedWrap);
    internal enum Outcome { Committed, CredentialsRejected, StaleSnapshot }

    public async Task<Outcome> PublishAsync(
        string accountId, string expectedStamp, string oldPassword, string newPassword,
        IReadOnlyCollection<Replacement> replacements, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(accountId) || string.IsNullOrWhiteSpace(expectedStamp)
            || replacements.Count is < 1 or > 1024)
            return Outcome.StaleSnapshot;

        var payloads = new Dictionary<Guid, Replacement>(replacements.Count);
        try
        {
            foreach (var candidate in replacements)
            {
                if (candidate.VolumeId == Guid.Empty || candidate.ExpectedVersion == Guid.Empty
                    || candidate.EncodedWrap.Length is < 1 or > 65536
                    || payloads.ContainsKey(candidate.VolumeId))
                    return Outcome.StaleSnapshot;
                payloads.Add(candidate.VolumeId, candidate with { EncodedWrap = candidate.EncodedWrap.ToArray() });
            }

            // Own the scope so a rejection cannot leave partially modified tracked
            // entities in the caller's context for a future SaveChanges to touch.
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var identity = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
            var account = await identity.FindByIdAsync(accountId);
            if (account is null || !string.Equals(account.SecurityStamp, expectedStamp, StringComparison.Ordinal))
                return Outcome.StaleSnapshot;

            var rows = await db.Set<ServerVolumePasswordWrapRecord>()
                .Where(row => row.AccountId == accountId)
                .Take(payloads.Count + 1)
                .ToListAsync(ct);
            if (rows.Count != payloads.Count
                || rows.Any(row => !payloads.TryGetValue(row.VolumeId, out var replacement)
                    || replacement.ExpectedVersion != row.Version))
                return Outcome.StaleSnapshot;

            // Every replacement must belong to a volume whose canonical import
            // marker is present in this same database transaction. An orphan row
            // must not accidentally become the active credential authority.
            foreach (Guid[] batch in payloads.Keys.Chunk(128))
            {
                int marked = await db.Set<ServerVolumePasswordWrapImportMarker>()
                    .CountAsync(marker => batch.Contains(marker.VolumeId)
                        && marker.LifecycleState == ServerVolumePasswordWrapImportMarker.Active
                        && marker.Revision != Guid.Empty && marker.VolumeName != null && marker.OwnerAccountId != null, ct);
                if (marked != batch.Length) return Outcome.StaleSnapshot;
            }

            // Identity updates via the same AppDbContext instance in this scope.
            var result = await identity.ChangePasswordAsync(account, oldPassword, newPassword);
            if (!result.Succeeded)
                return Outcome.CredentialsRejected;
            foreach (var row in rows)
            {
                row.EncodedWrap = payloads[row.VolumeId].EncodedWrap;
                row.Version = Guid.NewGuid();
            }
            await db.SaveChangesAsync(ct);

            // Do not report success or invalidate caches until the transaction is durable.
            // Commit errors are intentionally not mapped to a rejection: outcome may be unknown.
            await tx.CommitAsync(ct);
            return Outcome.Committed;
        }
        finally
        {
            foreach (var replacement in payloads.Values)
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(replacement.EncodedWrap);
        }
    }
}
