using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.Options;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

// Deliberately unavailable outside the isolated rehearsal host. This is not an
// activation mechanism for production volumes.
public sealed class E2eeCatalogDbRehearsal
{
    public const string EnvironmentName = "E2eeCatalogRehearsal";
    private readonly IServiceScopeFactory _scopes;
    private readonly IStorageProvider _storage;
    private readonly string? _volume;
    private readonly Guid _volumeId;
    private E2eeCatalogDbCutover.Witness? _mountedWitness;

    public static bool Configured(DatabaseOptions options) =>
        !string.IsNullOrEmpty(options.E2eeRehearsalVolume) || !string.IsNullOrEmpty(options.E2eeRehearsalVolumeId);

    public E2eeCatalogDbRehearsal(IServiceScopeFactory scopes, IStorageProvider storage,
        IHostEnvironment host, IOptions<CistaNasOptions> options)
    {
        _scopes = scopes;
        _storage = storage;
        var db = options.Value.Database;
        if (!Configured(db)) return;
        if (!host.IsEnvironment(EnvironmentName)
            || db.Provider.ToLowerInvariant() is not ("sqlite" or "postgresql")
            || string.IsNullOrWhiteSpace(db.E2eeRehearsalVolume)
            || !Guid.TryParseExact(db.E2eeRehearsalVolumeId, "N", out _volumeId) || _volumeId == Guid.Empty)
            throw new InvalidOperationException("DB E2EE rehearsal requires an isolated host, local DB provider and immutable volume identity.");
        _volume = db.E2eeRehearsalVolume;
    }

    internal bool Targets(string name) => string.Equals(_volume, name, StringComparison.Ordinal);

    // Called once on a fresh E2EE mount after route and user authorization.
    // Normal requests do not add an S3 metadata lookup per chunk.
    internal async Task ValidateMountAsync(string volume, VolumeHeader header)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
        {
            if (Targets(volume)) throw new VolumeException("The database catalog requires a stable volume ID.");
            return; // older legacy volumes cannot have an activation witness
        }
        var witness = await UseScopeAsync(db => E2eeCatalogDbCutover.InspectAsync(db, _storage, volume, volumeId));
        if (witness is not null && !Targets(volume))
            throw new VolumeException("The volume catalog is DB-authoritative. Refusing to mount with the JSON catalog.");
        if (Targets(volume))
        {
            _ = RequireCatalogId(header.VolumeId);
            Volatile.Write(ref _mountedWitness, witness);
        }
    }

    // The activation row is written before the object witness. A node that was
    // mounted before cutover must not commit to JSON after that row exists.
    internal async Task RequireLegacyWriteUnderLockAsync(string volume, VolumeHeader header, CancellationToken ct)
    {
        if (Targets(volume)) return;
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return;
        string id = E2eeCatalogShadowImport.GetCatalogId(_storage, volumeId);
        if (await UseScopeAsync(db => db.Set<E2eeCatalogImport>()
                .AnyAsync(x => x.Id == id && x.AuthorityEpoch.HasValue, ct)))
            throw new E2eeCatalogConflictException("The volume changed catalog authority. Reopen using the DB catalog.");
    }

    internal async Task RequireLegacyCatalogForDeletionAsync(string volume, VolumeHeader header)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return;
        var witness = await UseScopeAsync(db =>
            E2eeCatalogDbCutover.InspectAsync(db, _storage, volume, volumeId));
        if (witness is not null)
            throw new VolumeException("Refusing to delete a DB-authoritative E2EE volume with the legacy lifecycle.");
    }

    internal async Task<E2eeCatalog?> ReadDbGcCatalogUnderLockAsync(string volume, VolumeHeader header, CancellationToken ct)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return null;
        return await UseScopeAsync(async db =>
        {
            var witness = await E2eeCatalogDbCutover.InspectUnderLockAsync(db, _storage, volume, volumeId, ct);
            if (!Targets(volume))
            {
                if (witness is not null)
                    throw new FileServiceException("Refusing to collect DB-authoritative E2EE chunks using the legacy catalog.");
                return null;
            }
            string id = RequireCatalogId(header.VolumeId);
            return await E2eeCatalogDbSnapshot.LoadAsync(db, id, ct, includeStaging: true);
        });
    }

    internal async Task RequireLegacyBackupAsync(CancellationToken ct)
    {
        if (await UseScopeAsync(db => db.Set<E2eeCatalogImport>().AnyAsync(x => x.AuthorityEpoch != null, ct)))
            throw new InvalidOperationException("A DB E2EE catalog requires a verified database/object backup pair.");
    }

    internal string RequireCatalogId(string? mountedVolumeId)
    {
        if (!Guid.TryParseExact(mountedVolumeId, "N", out var mounted) || mounted != _volumeId)
            throw new InvalidDataException("The mounted E2EE volume does not match the database rehearsal.");
        return E2eeCatalogShadowImport.GetCatalogId(_storage, _volumeId);
    }

    internal string RecoveryScope()
        => _storage.RecoveryIdentity + "#" + Volatile.Read(ref _mountedWitness)?.Epoch.ToString("N");

    internal Task<T> UseAsync<T>(Func<AppDbContext, Task<T>> action)
        => UseScopeAsync(async db =>
        {
            string id = E2eeCatalogShadowImport.GetCatalogId(_storage, _volumeId);
            var expected = Volatile.Read(ref _mountedWitness);
            var current = await db.Set<E2eeCatalogImport>().AsNoTracking().Where(x => x.Id == id)
                .Select(x => new { x.AuthorityEpoch, x.AuthorityBaselineRevision, x.CatalogRevision }).SingleOrDefaultAsync();
            if (current is null || current.AuthorityEpoch != expected?.Epoch
                || (expected is not null && (current.AuthorityBaselineRevision != expected.BaselineRevision
                    || current.CatalogRevision < expected.BaselineRevision)))
                throw new VolumeException("The DB catalog epoch changed after mount. Refusing to read or save.");
            return await action(db);
        });

    private async Task<T> UseScopeAsync<T>(Func<AppDbContext, Task<T>> action)
    {
        await using var scope = _scopes.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }
}
