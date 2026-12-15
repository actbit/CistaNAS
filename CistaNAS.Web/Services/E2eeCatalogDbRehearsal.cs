using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.Options;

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

    internal string RequireCatalogId(string? mountedVolumeId)
    {
        if (!Guid.TryParseExact(mountedVolumeId, "N", out var mounted) || mounted != _volumeId)
            throw new InvalidDataException("The mounted E2EE volume does not match the database rehearsal.");
        return E2eeCatalogShadowImport.GetCatalogId(_storage, _volumeId);
    }

    internal async Task<T> UseAsync<T>(Func<AppDbContext, Task<T>> action)
    {
        await using var scope = _scopes.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }
}
