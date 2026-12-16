using System.Collections.Concurrent;
using System.Text.Json;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Services;

// Never infer authority from the presence or absence of legacy JSON. Shared
// PostgreSQL and the object-storage witness must agree for DB serving.
public sealed class E2eeCatalogDbRouter
{
    public const string EnvironmentName = "E2eeCatalogRehearsal";
    private readonly IServiceScopeFactory _scopes;
    private readonly IStorageProvider _storage;
    private readonly Dictionary<string, Binding> _bindings = new(StringComparer.Ordinal);
    private readonly bool _autoSelectPrepared;
    private readonly ConcurrentDictionary<string, Binding> _discovered = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, E2eeCatalogDbFence> _mounted = new(StringComparer.Ordinal);
    private sealed record Binding(Guid VolumeId, Guid? ExpectedEpoch, bool Rehearsal);

    private static bool UsesRehearsal(DatabaseOptions options) =>
        !string.IsNullOrEmpty(options.E2eeRehearsalVolume) || !string.IsNullOrEmpty(options.E2eeRehearsalVolumeId);

    public static bool Configured(DatabaseOptions options)
        => UsesRehearsal(options) || options.E2eeAuthoritativeVolumes.Count > 0;

    public E2eeCatalogDbRouter(IServiceScopeFactory scopes, IStorageProvider storage,
        IHostEnvironment host, IOptions<CistaNasOptions> options)
    {
        _scopes = scopes;
        _storage = storage;
        var db = options.Value.Database;
        if (UsesRehearsal(db))
        {
            if (!host.IsEnvironment(EnvironmentName) || db.E2eeAuthoritativeVolumes.Count != 0
                || db.Provider.ToLowerInvariant() is not ("sqlite" or "postgresql")
                || string.IsNullOrWhiteSpace(db.E2eeRehearsalVolume)
                || !Guid.TryParseExact(db.E2eeRehearsalVolumeId, "N", out var id) || id == Guid.Empty)
                throw new InvalidOperationException("DB E2EE rehearsal requires an isolated host, local DB provider and immutable volume identity.");
            _bindings.Add(db.E2eeRehearsalVolume, new(id, null, true));
            return;
        }
        bool safeServing = string.Equals(db.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
            && db.E2eeManualPairedBackups && !options.Value.Backup.Enabled;
        _autoSelectPrepared = safeServing && db.E2eeAutoSelectPreparedCatalogs;
        if (db.E2eeAuthoritativeVolumes.Count == 0) return;
        if (!safeServing)
            throw new InvalidOperationException("Serving DB E2EE catalogs requires shared PostgreSQL, manual verified paired backups, and legacy automatic backup disabled.");

        var ids = new HashSet<Guid>();
        foreach (var binding in db.E2eeAuthoritativeVolumes)
        {
            if (binding.Name.Length is 0 or > 128 || binding.Name is "." or ".."
                || binding.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
                || !Guid.TryParseExact(binding.VolumeId, "N", out var id) || id == Guid.Empty || !ids.Add(id)
                || !Guid.TryParseExact(binding.Epoch, "N", out var epoch) || epoch == Guid.Empty
                || !_bindings.TryAdd(binding.Name, new(id, epoch, false)))
                throw new InvalidOperationException("Each DB E2EE serving volume needs a unique name, immutable volume ID and verified authority epoch.");
        }
    }

    internal bool Targets(string name) => TryGetBinding(name, out _);

    private bool TryGetBinding(string name, out Binding binding)
        => _bindings.TryGetValue(name, out binding!) || _discovered.TryGetValue(name, out binding!);
    internal bool IsRehearsalTarget(string name) => _bindings.TryGetValue(name, out var binding) && binding.Rehearsal;

    internal async Task ValidateServingConfigurationAsync(CancellationToken ct)
    {
        foreach (var (volume, binding) in _bindings)
        {
            if (binding.Rehearsal) continue;
            byte[] bytes = await E2eeCatalogShadowImport.ReadAsync(_storage, $"{volume}/{VolumeHeader.FileName}",
                4 * 1024 * 1024, ct);
            var header = JsonSerializer.Deserialize<VolumeHeader>(bytes);
            if (header is not { IsE2ee: true, StorageMode: "chunk" })
                throw new InvalidOperationException("The configured DB E2EE volume header does not identify chunk storage.");
            await ValidateMountAsync(volume, header);
        }
    }

    // Validate before mounting a volume. Active DB catalog operations enforce
    // the pinned epoch in their own SELECT/transaction without another S3 GET.
    internal async Task ValidateMountAsync(string volume, VolumeHeader header)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
        {
            if (Targets(volume)) throw new VolumeException("The database catalog requires a stable volume ID.");
            return;
        }
        var witness = await UseAsync(db => E2eeCatalogDbCutover.InspectAsync(db, _storage, volume, volumeId));
        if (!TryGetBinding(volume, out var binding))
        {
            if (witness is null) return;
            if (!_autoSelectPrepared)
                throw new VolumeException("The volume catalog is DB-authoritative. Refusing to mount with the JSON catalog.");

            // Bind the first verified epoch for the process lifetime. A restore
            // or namespace change cannot quietly rebind an already used name.
            binding = _discovered.GetOrAdd(volume, new Binding(volumeId, witness.Epoch, false));
        }
        if (binding.VolumeId != volumeId || (!binding.Rehearsal &&
            (witness is null || witness.Epoch != binding.ExpectedEpoch)))
            throw new VolumeException("The configured DB E2EE authority does not match the mounted volume.");
        _mounted[volume] = new(witness?.Epoch, witness?.BaselineRevision);
    }

    // Make an already-mounted node fail closed if a different node publishes
    // a cutover. This is one indexed DB check on legacy requests, not an S3 lookup.
    internal async Task RequireLegacyAccessAsync(string volume, VolumeHeader header, CancellationToken ct)
    {
        if (Targets(volume)) return;
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return;
        string id = E2eeCatalogShadowImport.GetCatalogId(_storage, volumeId);
        if (await UseAsync(db => db.Set<E2eeCatalogImport>()
                .AnyAsync(x => x.Id == id && (x.AuthorityEpoch.HasValue || x.AuthorityBaselineRevision.HasValue), ct)))
            throw new E2eeCatalogConflictException("The volume changed catalog authority. Reopen using the DB catalog.");
    }

    internal async Task RequireLegacyCatalogForDeletionAsync(string volume, VolumeHeader header)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return;
        var witness = await UseAsync(db => E2eeCatalogDbCutover.InspectAsync(db, _storage, volume, volumeId));
        if (witness is not null)
            throw new VolumeException("Refusing to delete a DB-authoritative E2EE volume with the legacy lifecycle.");
    }

    internal async Task<E2eeCatalog?> ReadDbGcCatalogUnderLockAsync(string volume, VolumeHeader header, CancellationToken ct)
    {
        if (!Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            return null;
        return await UseAsync(async db =>
        {
            var witness = await E2eeCatalogDbCutover.InspectUnderLockAsync(db, _storage, volume, volumeId, ct);
            if (!TryGetBinding(volume, out var binding))
            {
                if (witness is not null)
                    throw new FileServiceException("Refusing to collect DB-authoritative E2EE chunks using the legacy catalog.");
                return null;
            }
            if (!binding.Rehearsal && (witness is null || witness.Epoch != binding.ExpectedEpoch))
                throw new FileServiceException("The configured DB E2EE authority does not match the storage witness.");
            string id = RequireCatalogId(volume, header.VolumeId);
            return await E2eeCatalogDbSnapshot.LoadAsync(db, id, ct, includeStaging: true,
                new E2eeCatalogDbFence(witness?.Epoch, witness?.BaselineRevision));
        });
    }

    internal async Task RequireLegacyBackupAsync(CancellationToken ct)
    {
        if (await UseAsync(db => db.Set<E2eeCatalogImport>().AnyAsync(x => x.AuthorityEpoch.HasValue || x.AuthorityBaselineRevision.HasValue, ct)))
            throw new InvalidOperationException("A DB E2EE catalog requires a verified database/object backup pair.");
    }

    internal string RequireCatalogId(string volume, string? mountedVolumeId)
    {
        if (!TryGetBinding(volume, out var binding) ||
            !Guid.TryParseExact(mountedVolumeId, "N", out var mounted) || mounted != binding.VolumeId)
            throw new InvalidDataException("The mounted E2EE volume does not match the configured database catalog.");
        return E2eeCatalogShadowImport.GetCatalogId(_storage, binding.VolumeId);
    }

    internal string RecoveryScope(E2eeCatalogDbFence fence)
        => _storage.RecoveryIdentity + "#" + fence.Epoch?.ToString("N");

    internal E2eeCatalogDbFence MountedFence(string volume)
        => _mounted.TryGetValue(volume, out var fence) ? fence
            : throw new InvalidDataException("The configured database catalog was not validated on mount.");

    internal async Task<T> UseAsync<T>(Func<AppDbContext, Task<T>> action)
    {
        await using var scope = _scopes.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }
}
