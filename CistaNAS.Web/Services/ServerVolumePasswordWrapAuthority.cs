using System.Data;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Resolves the active password-wrap source for a specific volume and account.</summary>
internal sealed class ServerVolumePasswordWrapAuthority(IServiceScopeFactory scopes)
{
    // Legacy means a caller may still consult the existing header only if the
    // installation and authenticated endpoint explicitly allow a legacy path.
    public enum Source { Legacy, CanonicalMissing, CanonicalPresent }
    public sealed record Snapshot(Source Authority, ServerVolumePasswordWrapRecord? Wrap);

    public async Task<Snapshot> ReadAsync(Guid volumeId, string accountId, CancellationToken ct)
    {
        if (volumeId == Guid.Empty || string.IsNullOrWhiteSpace(accountId) || accountId.Length > 256)
            throw new ArgumentException("An exact volume and account scope is required.");
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        // Read marker and scoped row in one database snapshot. A missing row for
        // an already imported volume cannot re-enable the old metadata path.
        var state = await
            (from marker in db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking()
             where marker.VolumeId == volumeId
             join row in db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().Where(r => r.AccountId == accountId)
                 on marker.VolumeId equals row.VolumeId into matches
             from wrap in matches.DefaultIfEmpty()
             select new { Wrap = wrap }).SingleOrDefaultAsync(ct);
        if (state is null) return new(Source.Legacy, null);
        if (state.Wrap is null) return new(Source.CanonicalMissing, null);
        if (state.Wrap.Version == Guid.Empty || state.Wrap.EncodedWrap.Length is < 1 or > 65536)
            throw new InvalidDataException("The canonical volume password wrap is invalid.");
        return new(Source.CanonicalPresent, state.Wrap);
    }

    /// <summary>
    /// Resolve only a complete, explicitly canonical header. A mismatched
    /// header/DB marker, an old password wrap in the header, or a missing owner
    /// fails closed. Legacy is null only when neither side claims canonical
    /// authority. The returned wraps are not written back to volume.json.
    /// </summary>
    internal async Task<IReadOnlyDictionary<string, VolumeHeader.UserWrappedKey>?> ReadCanonicalVolumeAsync(
        VolumeHeader header, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(header);
        bool declared = header.ServerPasswordWrapAuthority is not null;
        if (!Guid.TryParse(header.VolumeId, out Guid volumeId) || volumeId == Guid.Empty)
        {
            if (declared) throw new InvalidDataException("Canonical header has no stable volume ID.");
            return null;
        }
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        // Marker, membership and account names belong to the same DB snapshot.
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var marker = await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking()
            .SingleOrDefaultAsync(m => m.VolumeId == volumeId, ct);
        if (marker is null && !declared)
        {
            if (await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().AnyAsync(r => r.VolumeId == volumeId, ct))
                throw new InvalidDataException("An orphan canonical password-wrap record requires recovery.");
            return null;
        }
        if (marker is null || marker.LifecycleState != ServerVolumePasswordWrapImportMarker.Active
            || marker.Revision == Guid.Empty || marker.VolumeName != header.Name || string.IsNullOrWhiteSpace(marker.OwnerAccountId)
            || header.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps
            || !header.Encrypted || header.IsE2ee || header.EncryptionMode != "server" || header.StorageMode != "chunk"
            || header.EffectiveCipherAlgorithm == CistaNAS.Shared.Crypto.CipherAlgorithm.Aes256Xts
            || string.IsNullOrWhiteSpace(header.OwnerUser)
            || header.UserKeys.Any(pair => pair.Value.WrapType != "ecdh"))
            throw new InvalidDataException("The canonical password-wrap header and DB marker do not match.");

        var rows = await (from wrap in db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                          where wrap.VolumeId == volumeId
                          join account in db.Users.AsNoTracking() on wrap.AccountId equals account.Id
                          select new { wrap, account.UserName }).Take(4097).ToListAsync(ct);
        if (rows.Count is < 1 or > 4096
            || await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().CountAsync(w => w.VolumeId == volumeId, ct) != rows.Count)
            throw new InvalidDataException("The canonical password-wrap membership is invalid.");
        var result = new Dictionary<string, VolumeHeader.UserWrappedKey>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (string.IsNullOrWhiteSpace(row.UserName) || row.wrap.Version == Guid.Empty
                || header.UserKeys.ContainsKey(row.UserName)
                || !result.TryAdd(row.UserName,
                    ServerVolumePasswordWrapPreparation.ReadCurrent(row.wrap.EncodedWrap, row.UserName).UserKeys[row.UserName]))
                throw new InvalidDataException("Canonical password-wrap membership does not match exact accounts.");
        }
        if (!rows.Any(row => row.UserName == header.OwnerUser && row.wrap.AccountId == marker.OwnerAccountId))
            throw new InvalidDataException("The canonical volume owner has no password wrap.");
        return result;
    }
}
