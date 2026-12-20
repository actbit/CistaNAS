using System.Text.Json;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

internal enum V8BootstrapResult { Created, AlreadyCreated, Conflict, Invalid }

/// <summary>The V7 owner-password envelope shape, without recipient, previous, or extension fields.</summary>
internal sealed record V8OwnerPasswordWrap(string WrapType, V8OwnerPasswordKdf Kdf, V8WrappedGroupKey WrappedMasterKey);
internal sealed record V8OwnerPasswordKdf(string Algorithm, int Iterations, int MemoryKiB, int TimeCost, int Parallelism, byte[] Salt);
internal sealed record V8WrappedGroupKey(string Algorithm, byte[] Nonce, byte[] Ciphertext, byte[] Tag);

/// <summary>Dormant V8 bootstrap. Deployment and stable owner identity must come from trusted server context.</summary>
internal sealed class V8VolumeBootstrap(AppDbContext db)
{
    internal const int ProtocolVersion = 8;
    internal const long EmptyCatalogRevision = 0;

    internal async Task<V8BootstrapResult> CreateAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, V8OwnerPasswordWrap? wrap, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || authenticatedOwnerId.Length > 256 || !IsValid(wrap))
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
                VALUES ({deploymentId}, {volumeId}, {authenticatedOwnerId}, {ProtocolVersion}, 1,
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

    internal async Task<V8OwnerPasswordWrap?> ReadOwnAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, CancellationToken ct = default)
    {
        var encoded = await db.V8VolumeAuthorities.AsNoTracking()
            .Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId
                && v.OwnerId == authenticatedOwnerId && v.ProtocolVersion == ProtocolVersion
                && v.KeyEpoch == 1 && v.CatalogRevision.HasValue && !v.IsRetired)
            .Select(v => v.OwnerPasswordWrappedGroupKey).SingleOrDefaultAsync(ct);
        return encoded is null ? null : JsonSerializer.Deserialize<V8OwnerPasswordWrap>(encoded);
    }

    private static bool IsValid(V8OwnerPasswordWrap? wrap)
    {
        // The V8 owner bootstrap has one fixed profile. Do not accept legacy
        // password KDFs, or advertise an envelope clients cannot safely unlock.
        return wrap is
            {
                WrapType: "password",
                Kdf: { Algorithm: "argon2id", Iterations: 600_000, MemoryKiB: 65_536,
                    TimeCost: 4, Parallelism: 4, Salt.Length: 16 },
                WrappedMasterKey: { Algorithm: "aes-256-gcm", Nonce.Length: 12, Ciphertext.Length: 32, Tag.Length: 16 },
            };
    }
}
