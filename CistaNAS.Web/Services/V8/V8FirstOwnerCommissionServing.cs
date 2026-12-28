using System.Net;
using System.Security.Cryptography.X509Certificates;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

// An isolated first-volume control plane. It registers the encrypted signed
// wrap directly in PostgreSQL, using the existing offline first-owner gate.
// It never acquires a file-writer claim, creates objects or serves file data.
internal sealed class V8FirstOwnerCommissionServing(Guid deployment, V8SlotSignerPin pin, IPAddress address,
    int port, string certificate, string? certificatePassword, string[] allowedHosts, S3StorageProvider storage) : IAsyncDisposable
{
    internal const string OwnerMode = "verified-first-owner-commission-v1";
    internal Guid DeploymentId => deployment;
    internal IPAddress Address => address;
    internal int Port => port;
    internal string CertificatePath => certificate;
    internal string? CertificatePassword => certificatePassword;
    internal IStorageProvider Storage => storage;
    internal V8SequentialWriterDrain Drain { get; } = new();
    internal bool HostAllowed(string host) => allowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);
    internal V8SlotSignerPin? FindPinnedOwner(string ownerId) => ownerId == pin.UserId ? pin : null;

    internal async Task<V8BootstrapResult> CreateSignedVolumeAsync(V8VolumeBootstrap bootstrap, string ownerId,
        Guid volumeId, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct)
    {
        if (FindPinnedOwner(ownerId) is null) return V8BootstrapResult.Invalid;
        // Recheck the storage marker for every mutation, not merely at startup.
        // CreateFirstSignedAsync also locks the DB authority/admission tables,
        // requires no claims, and permits only an empty root or its exact replay.
        await RequireUnclaimedStorageAsync(storage, ct);
        return await bootstrap.CreateFirstSignedAsync(deployment, ownerId, volumeId, pin, request, ct);
    }

    internal Task CloseAfterHostStoppedAsync(CancellationToken ct) => Drain.StopAndDrainAsync(ct);
    public ValueTask DisposeAsync() => storage.DisposeAsync();

    private static async Task RequireUnclaimedStorageAsync(IStorageProvider storage, CancellationToken ct)
    {
        await V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(storage, ct);
        if (await storage.ExistsAsync(CanonicalStorageAdmission.Key, ct))
            throw new InvalidOperationException("Existing canonical storage claim prevents first-volume registration.");
    }

    internal static async Task<V8FirstOwnerCommissionServing?> TryPrepareAsync(IConfiguration configuration,
        CistaNasOptions options, CancellationToken ct = default)
    {
        var mode = options.V8.FirstOwnerCommissionServing;
        if (!mode.Enabled) return null;
        var storageOptions = options.Storage;
        var v8Location = V8MixedStorageConfiguration.ResolveV8(options);
        if (!mode.PreviousWritersStopped || options.V8.DeploymentId == Guid.Empty || !V8ContactIdentity.IsUserId(mode.OwnerId)
            || mode.OwnerFingerprint is not { Length: 64 } || !mode.OwnerFingerprint.All(Uri.IsHexDigit)
            || options.V8.NormalReadServing.Enabled || options.V8.NormalLocalWriteServing.Enabled || options.V8.NormalHttpsWriteServing.Enabled
            || options.V8.NormalPostgreSqlWriteServing.Enabled || options.V8.EnrollmentEnabled || options.V8.ReceiverSlotManagementEnabled
            || options.V8.PasswordVaultEnabled || options.Backup.Enabled || options.Database.CanonicalServerPasswordWrapsEnabled
            || options.Database.E2eeAuthoritativeVolumes.Count != 0 || !string.Equals(options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(storageOptions.Provider, "s3", StringComparison.OrdinalIgnoreCase) || !storageOptions.EnableImmutableCreate
            || !storageOptions.S3ConditionalRequests.PutIfNoneMatch || !storageOptions.S3ConditionalRequests.PutIfMatch
            || string.IsNullOrWhiteSpace(v8Location.Bucket) || string.IsNullOrWhiteSpace(v8Location.Prefix)
            || v8Location.Prefix.Trim('/').Length == 0 || v8Location.Prefix != v8Location.Prefix.Trim()
            || (!string.IsNullOrEmpty(storageOptions.EndpointOverride) != mode.CompatibleS3OptIn)
            || string.IsNullOrWhiteSpace(options.Database.ConnectionString) || mode.ListenPort is < 1024 or > 65535
            || System.Text.Encoding.UTF8.GetByteCount(options.Jwt.SigningKey ?? "") < 32
            || options.Network.SchemeMode != "https-redirect" || options.TrustedProxies.Count != 0
            || configuration.GetSection("PrivateV8OwnerPair").Exists() || configuration.GetSection("Kestrel:Endpoints").Exists()
            || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.GetValue<bool>("v7-restore-keys")
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || !Path.IsPathFullyQualified(mode.CertificatePath))
            throw new InvalidOperationException("First-owner registration requires an isolated stopped PostgreSQL/immutable S3 target and independently confirmed owner pin.");
        if (storageOptions.EndpointOverride is { Length: > 0 } endpoint && (!Uri.TryCreate(endpoint, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("https" or "http") || parsed.UserInfo.Length != 0 || parsed.Query.Length != 0 || parsed.Fragment.Length != 0))
            throw new InvalidDataException("Invalid compatible storage endpoint.");
        if (!IPAddress.TryParse(mode.ListenAddress, out var ip)) throw new InvalidDataException("Explicit unicast HTTPS listener required.");
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast) || ip.IsIPv6Multicast
            || ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.GetAddressBytes()[0] is >= 224 and <= 239)
            throw new InvalidDataException("Explicit unicast HTTPS listener required.");
        var hosts = (configuration["AllowedHosts"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (hosts.Length is < 1 or > 16 || hosts.Any(h => Uri.CheckHostName(h) == UriHostNameType.Unknown))
            throw new InvalidDataException("Explicit non-wildcard HTTPS host allowlist required.");
        string cert = Path.GetFullPath(mode.CertificatePath);
        V8NormalReadAdmission.RejectLink(cert);
        using (var tls = X509CertificateLoader.LoadPkcs12FromFile(cert, mode.CertificatePassword))
            if (!tls.HasPrivateKey || tls.NotBefore.ToUniversalTime() > DateTime.UtcNow || tls.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
                throw new InvalidDataException("Invalid HTTPS certificate.");
        var pg = new NpgsqlConnectionStringBuilder(options.Database.ConnectionString) { Pooling = false };
        if (string.IsNullOrWhiteSpace(pg.Database) || string.IsNullOrWhiteSpace(pg.Host)) throw new InvalidDataException("Explicit PostgreSQL target required.");
        var pin = new V8SlotSignerPin(mode.OwnerId, mode.OwnerFingerprint.ToUpperInvariant());
        var provider = new S3StorageProvider(v8Location.Bucket, storageOptions.RegionOrConnectionString ?? "us-east-1",
            storageOptions.EndpointOverride, v8Location.Prefix, storageOptions.S3ConditionalRequests, true);
        try
        {
            if (options.V8.NormalPostgreSqlWriteServing.MixedLegacy.Enabled)
            {
                // Commissioning remains isolated and does not serve or mutate
                // legacy data. Both stores must be unclaimed and distinct.
                await using var old = V8MixedStorageConfiguration.OpenLegacy(options);
                new V8MixedLegacyStorageSet(old, null, V8MixedStorageConfiguration.Budget(options.V8.NormalPostgreSqlWriteServing.MixedLegacy)).ValidateLive(provider);
                await RequireUnclaimedStorageAsync(old, ct);
            }
            await RequireUnclaimedStorageAsync(provider, ct);
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(pg.ConnectionString,
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
            if (!(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
                throw new InvalidDataException("Current stopped PostgreSQL schema required.");
            await V8OrdinaryWriterAdmissionGuard.RefusePostgreSqlClaimAsync(db, ct);
            if (await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(ct)) throw new InvalidDataException("Existing canonical database claim prevents first-owner setup.");
            var enrolled = await new V8SigningIdentityRegistry(db).ReadOwnAsync(options.V8.DeploymentId, pin.UserId, ct);
            if (enrolled is null || !V8ContactIdentity.TryConfirmPin(enrolled.Card, options.V8.DeploymentId, pin.UserId, pin.Fingerprint, out _))
                throw new InvalidDataException("The enrolled owner does not match the independent pin.");
            var existing = await db.V8VolumeAuthorities.AsNoTracking().Take(2).ToArrayAsync(ct);
            if (existing.Length > 1 || existing.Any(v => v.DeploymentId != options.V8.DeploymentId || v.OwnerId != pin.UserId
                || v.ProtocolVersion != 8 || v.KeyEpoch != 1 || v.CatalogRevision != 0 || v.IsRetired))
                throw new InvalidDataException("First-owner setup cannot serve an existing deployment.");
            if (existing.Length == 1 && await new V8VolumeBootstrap(db).ReadVerifiedCreationAsync(options.V8.DeploymentId, existing[0].VolumeId, pin, ct) is null)
                throw new InvalidDataException("Existing first-volume proof does not match the independent pin.");
            return new(options.V8.DeploymentId, pin, ip, mode.ListenPort, cert, mode.CertificatePassword, hosts, provider);
        }
        catch { await provider.DisposeAsync(); throw; }
    }
}
