using System.Data;
using System.Text.Json;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Identity;

/// <summary>Durable identity and state transitions for the stopped canonical
/// cutover qualification. No storage delete, provider write or route activation.
/// A prepared or retiring marker cannot be used for password unwrap.</summary>
internal sealed class ServerVolumePasswordWrapLifecycle(IServiceScopeFactory scopes)
{
    internal static async Task RequireOrdinaryStartupEmptyAsync(AppDbContext db, CancellationToken ct)
    {
        if (await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking().AnyAsync(ct)
            || await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().AnyAsync(ct)
            || await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(ct))
            throw new InvalidOperationException("Canonical server-volume credentials require the verified canonical lifecycle; ordinary startup is refused.");
    }

    internal async Task<Guid> BindPreparedAsync(VolumeHeader source, CancellationToken ct)
    {
        Guid id = RequireVolume(source, canonical: false);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var marker = await db.Set<ServerVolumePasswordWrapImportMarker>().SingleOrDefaultAsync(x => x.VolumeId == id, ct)
            ?? throw new InvalidDataException("The canonical import marker is missing.");
        var rows = await ReadMembersAsync(db, id, ct);
        var passwords = source.UserKeys.Where(pair => pair.Value.WrapType == "password").ToDictionary(
            pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        if (rows.Count != passwords.Count || !passwords.ContainsKey(source.OwnerUser)
            || source.UserKeys.Values.Any(w => w.WrapType != "password" && w.WrapType != "ecdh"))
            throw new InvalidDataException("The prepared DB membership does not match the source header.");
        foreach (var row in rows)
        {
            if (!passwords.TryGetValue(row.Username, out var original)
                || !JsonSerializer.SerializeToUtf8Bytes(original).AsSpan().SequenceEqual(row.Wrap.EncodedWrap))
                throw new InvalidDataException("A prepared DB wrap differs from the source header.");
        }
        string ownerId = rows.Single(x => x.Username == source.OwnerUser).Wrap.AccountId;
        if (marker.LifecycleState == ServerVolumePasswordWrapImportMarker.Prepared)
        {
            if (marker.VolumeName != source.Name || marker.OwnerAccountId != ownerId || marker.Revision == Guid.Empty)
                throw new InvalidDataException("The prepared lifecycle has a different identity.");
            return marker.Revision;
        }
        if (marker.LifecycleState != ServerVolumePasswordWrapImportMarker.Unbound
            || marker.VolumeName is not null || marker.OwnerAccountId is not null || marker.Revision != Guid.Empty
            || await db.Set<ServerVolumePasswordWrapImportMarker>().AnyAsync(x => x.VolumeId != id
                && x.VolumeName == source.Name && x.LifecycleState != ServerVolumePasswordWrapImportMarker.Retired, ct))
            throw new InvalidDataException("The volume lifecycle is not eligible for a fresh bound preparation.");
        marker.VolumeName = source.Name;
        marker.OwnerAccountId = ownerId;
        marker.LifecycleState = ServerVolumePasswordWrapImportMarker.Prepared;
        marker.Revision = Guid.NewGuid();
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return marker.Revision;
    }

    internal async Task<Guid> PrepareBoundAsync(VolumeHeader original,
        IReadOnlyCollection<ServerVolumePasswordWrapRecord> plan, CancellationToken ct)
    {
        Guid id = RequireVolume(original, canonical: false);
        var passwords = original.UserKeys.Where(p => p.Value.WrapType == "password")
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        if (plan.Count is < 1 or > 4096 || plan.Count != passwords.Count
            || !passwords.ContainsKey(original.OwnerUser)
            || original.UserKeys.Values.Any(w => w.WrapType != "password" && w.WrapType != "ecdh"))
            throw new InvalidDataException("The bound preparation has invalid password membership.");
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var markers = db.Set<ServerVolumePasswordWrapImportMarker>();
        if (await markers.AnyAsync(x => x.VolumeId == id || (x.VolumeName == original.Name
                && x.LifecycleState != ServerVolumePasswordWrapImportMarker.Retired), ct)
            || await db.Set<ServerVolumePasswordWrapRecord>().AnyAsync(x => x.VolumeId == id, ct))
            throw new InvalidDataException("The volume name or stable identity already has canonical history.");
        var accounts = new HashSet<string>(StringComparer.Ordinal);
        string? ownerId = null;
        var prepared = new List<ServerVolumePasswordWrapRecord>();
        foreach (var row in plan)
        {
            if (row.VolumeId != id || row.Version == Guid.Empty || !accounts.Add(row.AccountId))
                throw new InvalidDataException("The bound preparation has a mismatched account or volume.");
            var user = await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == row.AccountId, ct);
            if (user?.UserName is not { Length: > 0 } name || !passwords.Remove(name, out var expected)
                || !JsonSerializer.SerializeToUtf8Bytes(expected).AsSpan().SequenceEqual(row.EncodedWrap))
                throw new InvalidDataException("The planned wrap does not match the exact source account and header.");
            _ = ServerVolumePasswordWrapPreparation.ReadCurrent(row.EncodedWrap, name);
            if (name == original.OwnerUser) ownerId = user.Id;
            prepared.Add(new ServerVolumePasswordWrapRecord
            {
                VolumeId = id, AccountId = user.Id, Version = row.Version, EncodedWrap = row.EncodedWrap.ToArray()
            });
        }
        if (ownerId is null || passwords.Count != 0)
            throw new InvalidDataException("The owner or another source member is missing.");
        var marker = new ServerVolumePasswordWrapImportMarker
        {
            VolumeId = id, VolumeName = original.Name, OwnerAccountId = ownerId,
            LifecycleState = ServerVolumePasswordWrapImportMarker.Prepared, Revision = Guid.NewGuid()
        };
        markers.Add(marker);
        db.AddRange(prepared);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return marker.Revision;
    }

    // Caller must independently read back the exact stripped header and verify
    // its durable storage cut. A failure cannot make a legacy wrap authoritative.
    internal async Task ActivatePreparedAsync(VolumeHeader stored, Guid expectedRevision, CancellationToken ct)
    {
        Guid id = RequireVolume(stored, canonical: true);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var marker = await db.Set<ServerVolumePasswordWrapImportMarker>().SingleOrDefaultAsync(x => x.VolumeId == id, ct)
            ?? throw new InvalidDataException("The prepared lifecycle is missing.");
        var rows = await ReadMembersAsync(db, id, ct);
        if (marker.LifecycleState != ServerVolumePasswordWrapImportMarker.Prepared
            || expectedRevision == Guid.Empty || marker.Revision != expectedRevision || marker.VolumeName != stored.Name
            || !rows.Any(row => row.Username == stored.OwnerUser && row.Wrap.AccountId == marker.OwnerAccountId)
            || rows.Any(row => stored.UserKeys.ContainsKey(row.Username)))
            throw new InvalidDataException("The stripped header does not match the prepared owner and membership.");
        marker.LifecycleState = ServerVolumePasswordWrapImportMarker.Active;
        marker.Revision = Guid.NewGuid();
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }

    internal sealed record Retirement(Guid VolumeId, string Name, string OwnerAccountId, Guid Revision);

    internal async Task<Retirement?> ReadRetiringAsync(string name, string ownerId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var rows = await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking()
            .Where(m => m.VolumeName == name && m.LifecycleState == ServerVolumePasswordWrapImportMarker.Retiring)
            .Take(2).ToArrayAsync(ct);
        if (rows.Length == 0) return null;
        if (rows.Length != 1 || rows[0].OwnerAccountId != ownerId || rows[0].Revision == Guid.Empty)
            throw new InvalidDataException("The retiring volume does not match the exact owner.");
        return new(rows[0].VolumeId, name, ownerId, rows[0].Revision);
    }

    internal async Task<Retirement> BeginRetiringAsync(VolumeHeader stored, string ownerId, CancellationToken ct)
    {
        Guid id = RequireVolume(stored, canonical: true);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var marker = await db.Set<ServerVolumePasswordWrapImportMarker>().SingleOrDefaultAsync(m => m.VolumeId == id, ct)
            ?? throw new InvalidDataException("The canonical lifecycle marker is missing.");
        if (marker.VolumeName != stored.Name || marker.OwnerAccountId != ownerId || marker.Revision == Guid.Empty
            || !await db.Users.AsNoTracking().AnyAsync(u => u.Id == ownerId && u.UserName == stored.OwnerUser, ct))
            throw new InvalidDataException("The retiring volume does not match the canonical owner.");
        if (marker.LifecycleState == ServerVolumePasswordWrapImportMarker.Retiring)
            return new(id, stored.Name, ownerId, marker.Revision);
        if (marker.LifecycleState != ServerVolumePasswordWrapImportMarker.Active)
            throw new InvalidDataException("Only an active canonical volume may begin retirement.");
        marker.LifecycleState = ServerVolumePasswordWrapImportMarker.Retiring;
        marker.Revision = Guid.NewGuid();
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return new(id, stored.Name, ownerId, marker.Revision);
    }

    // Only after the caller has completed and independently checked storage
    // absence. Retain the durable identity tombstone; no silent resurrection.
    internal async Task CompleteRetiringAsync(Retirement expected, bool verifiedStorageAbsent, CancellationToken ct)
    {
        if (!verifiedStorageAbsent) throw new InvalidDataException("Storage absence has not been verified.");
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        var marker = await db.Set<ServerVolumePasswordWrapImportMarker>().SingleOrDefaultAsync(m => m.VolumeId == expected.VolumeId, ct)
            ?? throw new InvalidDataException("The retirement marker is missing.");
        if (marker.LifecycleState != ServerVolumePasswordWrapImportMarker.Retiring || marker.Revision != expected.Revision
            || marker.VolumeName != expected.Name || marker.OwnerAccountId != expected.OwnerAccountId)
            throw new InvalidDataException("The retirement marker changed.");
        db.RemoveRange(await db.Set<ServerVolumePasswordWrapRecord>().Where(r => r.VolumeId == expected.VolumeId).ToArrayAsync(ct));
        marker.LifecycleState = ServerVolumePasswordWrapImportMarker.Retired;
        marker.Revision = Guid.NewGuid();
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }

    private static Guid RequireVolume(VolumeHeader header, bool canonical)
    {
        if (!header.Encrypted || header.IsE2ee || header.EncryptionMode != "server" || header.StorageMode != "chunk"
            || header.EffectiveCipherAlgorithm == CistaNAS.Shared.Crypto.CipherAlgorithm.Aes256Xts
            || !Guid.TryParse(header.VolumeId, out Guid id) || id == Guid.Empty
            || string.IsNullOrWhiteSpace(header.Name) || header.Name.Length > 128
            || string.IsNullOrWhiteSpace(header.OwnerUser)
            || (canonical ? header.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps
                || header.UserKeys.Any(pair => pair.Value.WrapType != "ecdh")
                : header.ServerPasswordWrapAuthority is not null))
            throw new InvalidDataException("The volume header is not an exact canonical lifecycle candidate.");
        return id;
    }

    private sealed record Member(string Username, ServerVolumePasswordWrapRecord Wrap);

    private static async Task<List<Member>> ReadMembersAsync(AppDbContext db, Guid id, CancellationToken ct)
    {
        var rows = await (from wrap in db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                          where wrap.VolumeId == id
                          join user in db.Users.AsNoTracking() on wrap.AccountId equals user.Id
                          select new { wrap, user.UserName }).Take(4097).ToListAsync(ct);
        if (rows.Count is < 1 or > 4096
            || rows.Count != await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().CountAsync(r => r.VolumeId == id, ct))
            throw new InvalidDataException("The lifecycle membership is incomplete.");
        var result = new List<Member>(rows.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (string.IsNullOrWhiteSpace(row.UserName) || row.wrap.Version == Guid.Empty || !seen.Add(row.UserName))
                throw new InvalidDataException("The lifecycle membership has an invalid stable account.");
            _ = ServerVolumePasswordWrapPreparation.ReadCurrent(row.wrap.EncodedWrap, row.UserName);
            result.Add(new(row.UserName, row.wrap));
        }
        return result;
    }
}
