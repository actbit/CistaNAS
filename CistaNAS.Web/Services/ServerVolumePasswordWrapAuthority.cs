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
}
