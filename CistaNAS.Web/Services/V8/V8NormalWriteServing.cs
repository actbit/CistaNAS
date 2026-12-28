using System.Net;
using System.Security.Cryptography.X509Certificates;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Common existing-volume normal HTTPS writer surface. The PostgreSQL
/// path is explicitly prepared, retains the active claim on host stop, and can
/// close only via the offline exact fresh-backup operator. Dynamic creation is a separate explicit opt-in;
/// no default activation.</summary>
internal sealed class V8NormalWriteServing(Guid deployment, V8SequentialWriterDrain drain,
    IPAddress address, int port, bool normalHttps, Func<string, bool> hostAllowed, string certificatePath,
    string? certificatePassword, IStorageProvider storage, Func<AppDbContext> open,
    V8NormalWriterAdmissionLimits limits, Func<CancellationToken, Task> close, IAsyncDisposable? ownedStorage = null, bool existingVolumeControlPlane = false,
    V8PostgreSqlWriterAdmission.State? dynamicClaim = null, IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? dynamicPins = null,
    V8PostgreSqlWriterAdmission.State? vaultClaim = null, bool requireSignedVolumeCreationProofs = false,
    V8MixedLegacyStorageSet? mixedLegacy = null) : IAsyncDisposable
{
    internal Guid DeploymentId => deployment;
    internal V8SequentialWriterDrain Drain => drain;
    internal IPAddress Address => address;
    internal int Port => port;
    internal bool IsNormalHttps => normalHttps;
    internal bool ExistingVolumeControlPlane => existingVolumeControlPlane;
    internal bool MixedLegacyCoexistence => mixedLegacy is not null;
    internal IStorageProvider? LegacyStorage => mixedLegacy?.Live;
    internal bool DynamicSignedVolumeCreation => dynamicClaim is not null && dynamicPins is not null;
    internal V8PostgreSqlWriterAdmission.State? VaultClaim => vaultClaim;
    internal const string StrictSignedOwnerMode = "verified-normal-writer-strict-signed-volume-control-v1";
    internal const string StrictSignedVaultMode = "verified-normal-writer-strict-signed-volume-vault-control-v1";
    internal const string MixedSignedOwnerMode = "verified-normal-writer-mixed-strict-signed-volume-control-v1";
    internal const string MixedSignedVaultMode = "verified-normal-writer-mixed-strict-signed-volume-vault-control-v1";
    internal string? SignedOwnerMode => DynamicSignedVolumeCreation ? requireSignedVolumeCreationProofs
        ? MixedLegacyCoexistence ? MixedSignedOwnerMode : StrictSignedOwnerMode : "verified-normal-writer-signed-volume-control-v1" : null;
    internal string? VaultOwnerMode => vaultClaim is null ? null : DynamicSignedVolumeCreation
        ? requireSignedVolumeCreationProofs ? MixedLegacyCoexistence ? MixedSignedVaultMode : StrictSignedVaultMode : "verified-normal-writer-signed-volume-vault-control-v1"
        : "verified-normal-writer-existing-vault-control-v1";
    internal V8SlotSignerPin? FindPinnedOwner(string ownerId)
    {
        if (!DynamicSignedVolumeCreation) return null;
        var found = dynamicPins!.Where(c => c.IndependentlyPinnedOwner.UserId == ownerId)
            .Select(c => c.IndependentlyPinnedOwner.Fingerprint).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return found.Length == 1 ? new(ownerId, found[0].ToUpperInvariant()) : null;
    }
    internal Task<V8BootstrapResult> CreateSignedVolumeAsync(V8VolumeBootstrap bootstrap, string ownerId, Guid volumeId,
        V8SignedOwnerVolumeBootstrap? request, CancellationToken ct)
    {
        var pin = FindPinnedOwner(ownerId);
        if (pin is null || dynamicClaim is null || dynamicPins is null) return Task.FromResult(V8BootstrapResult.Invalid);
        return bootstrap.CreateSignedUnderActiveClaimAsync(dynamicClaim, dynamicPins, ownerId, volumeId, pin, request, ct);
    }
    internal bool HostAllowed(string host) => hostAllowed(host);
    internal string CertificatePath => certificatePath;
    internal string? CertificatePassword => certificatePassword;
    internal IStorageProvider Storage => storage;
    internal AppDbContext Open() => open();
    internal V8NormalWriterAdmissionLimits AdmissionLimits => limits;
    internal Task CloseAfterHostStoppedAsync(CancellationToken ct) => close(ct);
    public async ValueTask DisposeAsync()
    {
        try { if (ownedStorage is not null) await ownedStorage.DisposeAsync(); }
        finally { if (mixedLegacy?.Live is IAsyncDisposable legacy) await legacy.DisposeAsync(); }
    }

    internal static async Task<V8NormalWriteServing?> TryPrepareAsync(IConfiguration configuration, CistaNasOptions options,
        CancellationToken ct = default)
    {
        var mode = options.V8.NormalPostgreSqlWriteServing;
        var v8Location = V8MixedStorageConfiguration.ResolveV8(options);
        if (V8MixedStorageConfiguration.HasConfiguration(options.V8.NormalLocalWriteServing.MixedLegacy)
            || V8MixedStorageConfiguration.HasConfiguration(options.V8.NormalHttpsWriteServing.MixedLegacy)
            || mode.MixedLegacy.Enabled && (!mode.Enabled || !mode.RequireSignedVolumeCreationProofs || !options.V7.Enabled))
            throw new InvalidOperationException("Mixed legacy serving requires the strict prepared PostgreSQL writer and V7 capability.");
        if (options.V8.NormalLocalWriteServing.RequireSignedVolumeCreationProofs || options.V8.NormalHttpsWriteServing.RequireSignedVolumeCreationProofs
            || mode.RequireSignedVolumeCreationProofs && (!mode.Enabled || !mode.ExistingVolumeControlPlaneEnabled || !mode.DynamicSignedVolumeCreationEnabled)
            || options.V8.NormalLocalWriteServing.ExistingVolumeControlPlaneEnabled || options.V8.NormalHttpsWriteServing.ExistingVolumeControlPlaneEnabled
            || options.V8.NormalLocalWriteServing.DynamicSignedVolumeCreationEnabled || options.V8.NormalHttpsWriteServing.DynamicSignedVolumeCreationEnabled
            || options.V8.NormalLocalWriteServing.PasswordVaultControlPlaneEnabled || options.V8.NormalHttpsWriteServing.PasswordVaultControlPlaneEnabled
            || (mode.DynamicSignedVolumeCreationEnabled || mode.PasswordVaultControlPlaneEnabled) && (!mode.Enabled || !mode.ExistingVolumeControlPlaneEnabled))
            throw new InvalidOperationException("Existing-volume control-plane mutation requires the prepared PostgreSQL writer profile.");
        if (!mode.Enabled)
        {
            var local = await V8NormalLocalWriteServing.TryPrepareAsync(configuration, options, ct);
            return local is null ? null : new(local.DeploymentId, local.Drain, local.Address, local.Port,
                local.IsNormalHttps, local.HostAllowed, local.CertificatePath, local.CertificatePassword, local.Storage,
                local.Open, local.AdmissionLimits, local.CloseAfterHostStoppedAsync);
        }
        // No alternative writer/read-only/private/legacy profile, setup, control
        // plane or proxy may run against the qualified pair concurrently.
        if (options.V8.NormalLocalWriteServing.Enabled || options.V8.NormalHttpsWriteServing.Enabled || options.V8.NormalReadServing.Enabled
            || !mode.PreviousWritersStopped || options.V8.DeploymentId == Guid.Empty
            || !string.Equals(options.Storage.Provider, "s3", StringComparison.OrdinalIgnoreCase)
            || !options.Storage.EnableImmutableCreate || !options.Storage.S3ConditionalRequests.PutIfNoneMatch || !options.Storage.S3ConditionalRequests.PutIfMatch
            || string.IsNullOrWhiteSpace(v8Location.Bucket) || string.IsNullOrWhiteSpace(v8Location.Prefix)
            || v8Location.Prefix.Trim('/').Length == 0 || v8Location.Prefix != v8Location.Prefix.Trim()
            || (!string.IsNullOrEmpty(options.Storage.EndpointOverride) != mode.CompatibleS3OptIn)
            || !string.Equals(options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
            || options.Backup.Enabled || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || options.V8.PasswordVaultEnabled || options.V8.EnrollmentEnabled || options.V8.ReceiverSlotManagementEnabled
            || System.Text.Encoding.UTF8.GetByteCount(options.Jwt.SigningKey ?? "") < 32
            || configuration.GetSection("PrivateV8OwnerPair").Exists() || configuration.GetSection("Kestrel:Endpoints").Exists()
            || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || configuration.GetValue<bool>("v7-restore-keys") || options.Network.SchemeMode != "https-redirect"
            || options.TrustedProxies.Count != 0 || mode.ListenPort is < 1024 or > 65535
            || !Path.IsPathFullyQualified(mode.CertificatePath))
            throw new InvalidOperationException("The PostgreSQL V8 writer requires an explicitly prepared isolated direct HTTPS PostgreSQL/immutable S3 pair.");
        if (options.Storage.EndpointOverride is { Length: > 0 } endpoint && (!Uri.TryCreate(endpoint, UriKind.Absolute, out var parsed)
            || parsed.Scheme is not ("https" or "http") || parsed.UserInfo.Length != 0 || parsed.Query.Length != 0 || parsed.Fragment.Length != 0))
            throw new InvalidDataException("Invalid compatible S3 endpoint.");
        if (!IPAddress.TryParse(mode.ListenAddress, out var ip)) throw new InvalidOperationException("Explicit unicast HTTPS address required.");
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.Broadcast) || ip.IsIPv6Multicast
            || ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.GetAddressBytes()[0] is >= 224 and <= 239)
            throw new InvalidOperationException("Explicit unicast HTTPS address required.");
        string[] hosts = (configuration["AllowedHosts"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (hosts.Length is < 1 or > 16 || hosts.Any(h => Uri.CheckHostName(h) == UriHostNameType.Unknown))
            throw new InvalidOperationException("Explicit non-wildcard HTTPS host allowlist required.");
        string cert = Path.GetFullPath(mode.CertificatePath);
        V8NormalReadAdmission.RejectLink(cert);
        if (!File.Exists(cert)) throw new InvalidDataException("The HTTPS TLS certificate is unavailable.");
        using (var tls = X509CertificateLoader.LoadPkcs12FromFile(cert, mode.CertificatePassword))
            if (!tls.HasPrivateKey || tls.NotBefore.ToUniversalTime() > DateTime.UtcNow || tls.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
                throw new InvalidDataException("The HTTPS TLS certificate is invalid.");
        V8LocalWriterAdmission.RefuseOrdinaryRootMarkers(options);
        if (mode.Volumes.Count is < 1 or > V8QuiescedLocalPair.MaxPairedVolumes
            || mode.Volumes.Any(v => v.VolumeId == Guid.Empty || v.Epoch != 1 || v.OwnerId.Length is < 1 or > 256
                || v.OwnerFingerprint.Length != 64 || !v.OwnerFingerprint.All(Uri.IsHexDigit)))
            throw new InvalidDataException("The complete independent owner pin set is required.");
        var pins = mode.Volumes.Select(v => new V8QuiescedLocalPair.VolumeCut(
            new(options.V8.DeploymentId, v.VolumeId, v.Epoch, 0), new(v.OwnerId, v.OwnerFingerprint.ToUpperInvariant()))).ToArray();
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
            TimeSpan.FromSeconds(mode.VerificationTimeoutSeconds));
        int maximumVolumes = mode.DynamicSignedVolumeCreationEnabled ? V8QuiescedLocalPair.MaxPairedVolumes : pins.Length;
        var admission = V8NormalWriterAdmissionLimits.Create(mode, maximumVolumes, budget);
        long futureCiphertextHeadroom = mode.RequireSignedVolumeCreationProofs
            ? admission.RequiredFutureCiphertextHeadroom(maximumVolumes) : 0;
        if (string.IsNullOrWhiteSpace(options.Database.ConnectionString)) throw new InvalidDataException("Explicit PostgreSQL connection required.");
        var pg = new NpgsqlConnectionStringBuilder(options.Database.ConnectionString) { Pooling = false };
        if (string.IsNullOrWhiteSpace(pg.Database) || string.IsNullOrWhiteSpace(pg.Host)) throw new InvalidDataException("Explicit PostgreSQL database and host required.");
        AppDbContext OpenPg() => new(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(pg.ConnectionString,
            m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
        var storage = new S3StorageProvider(v8Location.Bucket, options.Storage.RegionOrConnectionString ?? "us-east-1",
            options.Storage.EndpointOverride, v8Location.Prefix, options.Storage.S3ConditionalRequests, true);
        S3StorageProvider? legacyStorage = null;
        try
        {
            V8MixedLegacyStorageSet? mixed = null;
            if (mode.MixedLegacy.Enabled)
            {
                legacyStorage = V8MixedStorageConfiguration.OpenLegacy(options);
                mixed = new(legacyStorage, null, V8MixedStorageConfiguration.Budget(mode.MixedLegacy));
                mixed.ValidateLive(storage);
            }
            // Do not initialize, migrate, qualify or touch an unprepared pair.
            await using var db = OpenPg();
            var cuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(db, pins, ct, allowSignedExtensions: mode.DynamicSignedVolumeCreationEnabled, requireSignedVolumeCreationProofs: mode.RequireSignedVolumeCreationProofs);
            var claim = await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(db, storage, cuts, true, budget, ct, mode.CompatibleS3OptIn, mode.RequireSignedVolumeCreationProofs, futureCiphertextHeadroom, mixed)
                ?? throw new InvalidOperationException("The matching closed PostgreSQL V8 writer admission was refused.");
            async Task RetainActiveAfterDrain(CancellationToken stop)
            {
                await claim.Drain.StopAndDrainAsync(stop);
                await using var check = OpenPg();
                if (!await V8PostgreSqlWriterAdmission.MatchesAsync(check, storage, claim.Active, stop, mixed))
                    throw new InvalidOperationException("The drained PostgreSQL V8 writer admission is uncertain.");
                // A PostgreSQL writer cannot legitimately publish a fresh
                // independent pg_dump/restore inside this shutdown callback.
                // Retain the exact active claim for the explicit offline close.
                Console.WriteLine("V8_PG_NORMAL_WRITER_DRAINED_ACTIVE_RETAINED");
            }
            return new(claim.Active.DeploymentId, claim.Drain, ip, mode.ListenPort, true,
                host => hosts.Contains(host, StringComparer.OrdinalIgnoreCase), cert, mode.CertificatePassword,
                storage, OpenPg, admission, RetainActiveAfterDrain, storage, mode.ExistingVolumeControlPlaneEnabled,
                mode.DynamicSignedVolumeCreationEnabled ? claim.Active : null, mode.DynamicSignedVolumeCreationEnabled ? cuts : null,
                mode.PasswordVaultControlPlaneEnabled ? claim.Active : null, mode.RequireSignedVolumeCreationProofs, mixed);
        }
        catch
        {
            try { await storage.DisposeAsync(); }
            finally { if (legacyStorage is not null) await legacyStorage.DisposeAsync(); }
            throw;
        }
    }
}
