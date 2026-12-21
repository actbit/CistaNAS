using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

internal enum V8BootstrapResult { Created, AlreadyCreated, Conflict, Invalid }

/// <summary>Dormant V8 bootstrap. Deployment and stable owner identity must come from trusted server context.</summary>
internal sealed class V8VolumeBootstrap(AppDbContext db)
{
    internal const int ProtocolVersion = V8OwnerPasswordBootstrap.ProtocolVersion;
    internal const long EmptyCatalogRevision = 0;

    internal async Task<V8BootstrapResult> CreateAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, V8OwnerPasswordWrap? wrap, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || authenticatedOwnerId.Length > 256 || !V8OwnerPasswordBootstrap.HasSupportedWrap(wrap))
            return V8BootstrapResult.Invalid;

        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 bootstrap requires a clean, standalone database unit of work.");

        // This DTO exclusively contains validated, bounded opaque metadata. Snapshot it before I/O.
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(wrap);
        // A single parameterized INSERT is atomic on both providers. It neither flushes
        // unrelated tracked state nor conflicts with an already tracked authority instance.
        try
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8VolumeAuthorities"
                    ("DeploymentId", "VolumeId", "OwnerId", "ProtocolVersion", "KeyEpoch", "CatalogRevision",
                     "OwnerPasswordWrappedGroupKey", "IsRetired")
                VALUES ({deploymentId}, {volumeId}, {authenticatedOwnerId}, {ProtocolVersion}, {V8OwnerPasswordBootstrap.InitialKeyEpoch},
                        {EmptyCatalogRevision}, {encoded}, {false})
                """, ct);
            return V8BootstrapResult.Created;
        }
        catch (Exception ex) when (ex is SqliteException { SqliteExtendedErrorCode: 1555 }
            or PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            var existing = await db.V8VolumeAuthorities.AsNoTracking()
                .SingleOrDefaultAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct);
            if (existing is null) throw;
            return existing is { IsRetired: false, ProtocolVersion: ProtocolVersion,
                       OwnerPasswordWrappedGroupKey: { } persisted }
                   && string.Equals(existing.OwnerId, authenticatedOwnerId, StringComparison.Ordinal)
                   && persisted.AsSpan().SequenceEqual(encoded)
                ? V8BootstrapResult.AlreadyCreated : V8BootstrapResult.Conflict;
        }
    }

    internal const int OwnerPageLimit = 64;

    internal async Task<(Guid[] VolumeIds, Guid? NextAfter)> ListOwnAsync(Guid deploymentId,
        string authenticatedOwnerId, Guid? after, int limit, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || after == Guid.Empty || limit is < 1 or > OwnerPageLimit)
            throw new ArgumentException("Invalid V8 owner volume page scope.");
        var query = db.V8VolumeAuthorities.AsNoTracking()
            .Where(v => v.DeploymentId == deploymentId && v.OwnerId == authenticatedOwnerId
                && v.ProtocolVersion == ProtocolVersion && v.KeyEpoch == V8OwnerPasswordBootstrap.InitialKeyEpoch
                && v.CatalogRevision.HasValue && !v.IsRetired && v.OwnerPasswordWrappedGroupKey != null);
        if (after is Guid cursor)
            query = query.Where(v => v.VolumeId.CompareTo(cursor) > 0);
        var ids = await query.OrderBy(v => v.VolumeId).Select(v => v.VolumeId).Take(limit + 1).ToArrayAsync(ct);
        return ids.Length > limit ? (ids[..limit], ids[limit - 1]) : (ids, null);
    }

    internal async Task<V8OwnerPasswordWrap?> ReadOwnAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, CancellationToken ct = default)
    {
        var encoded = await db.V8VolumeAuthorities.AsNoTracking()
            .Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId
                && v.OwnerId == authenticatedOwnerId && v.ProtocolVersion == ProtocolVersion
                && v.KeyEpoch == V8OwnerPasswordBootstrap.InitialKeyEpoch && v.CatalogRevision.HasValue && !v.IsRetired)
            .Select(v => v.OwnerPasswordWrappedGroupKey).SingleOrDefaultAsync(ct);
        return encoded is null ? null : JsonSerializer.Deserialize<V8OwnerPasswordWrap>(encoded);
    }

}
