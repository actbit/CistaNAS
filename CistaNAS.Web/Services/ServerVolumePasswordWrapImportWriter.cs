using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>
/// Persists a verified offline import plan and its one-time markers together.
/// Does not activate DB authority on any live volume.
/// </summary>
internal sealed class ServerVolumePasswordWrapImportWriter(IServiceScopeFactory scopes)
{
    public async Task ImportAsync(IReadOnlyCollection<ServerVolumePasswordWrapRecord> plan, CancellationToken ct)
    {
        if (plan.Count is < 1 or > 4096)
            throw new InvalidDataException("Invalid password-wrap import size.");
        var rows = new Dictionary<(Guid, string), ServerVolumePasswordWrapRecord>(plan.Count);
        foreach (var row in plan)
        {
            if (row.VolumeId == Guid.Empty || row.Version == Guid.Empty
                || string.IsNullOrWhiteSpace(row.AccountId) || row.AccountId.Length > 256
                || row.EncodedWrap.Length is < 1 or > 65536
                || !rows.TryAdd((row.VolumeId, row.AccountId), new()
                {
                    VolumeId = row.VolumeId, AccountId = row.AccountId, Version = row.Version,
                    EncodedWrap = row.EncodedWrap.ToArray(),
                }))
                throw new InvalidDataException("Invalid or duplicate planned password wrap.");
        }
        var volumeIds = rows.Keys.Select(key => key.Item1).Distinct().ToArray();
        if (volumeIds.Length > 1024)
            throw new InvalidDataException("Too many volumes in one password-wrap import.");

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var markers = db.Set<ServerVolumePasswordWrapImportMarker>();
        var wraps = db.Set<ServerVolumePasswordWrapRecord>();
        foreach (Guid[] batch in volumeIds.Chunk(128))
        {
            if (await markers.AnyAsync(row => batch.Contains(row.VolumeId), ct)
                || await wraps.AnyAsync(row => batch.Contains(row.VolumeId), ct))
                throw new InvalidDataException("This volume already has canonical password-wrap history.");
        }
        markers.AddRange(volumeIds.Select(id => new ServerVolumePasswordWrapImportMarker { VolumeId = id }));
        wraps.AddRange(rows.Values);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }
}
