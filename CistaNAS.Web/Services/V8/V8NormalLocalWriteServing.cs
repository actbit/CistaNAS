using System.Net;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Explicitly qualified existing-volume write profiles over local storage.
/// Both require separate durable stopped-pair preparation. The normal HTTPS
/// profile binds an explicit address and host list, never the private wire.
/// No automatic setup, legacy storage, new owner enrollment/volume creation,
/// reverse proxy forwarding, or implicit recovery.</summary>
internal sealed class V8NormalLocalWriteServing(V8LocalWriterAdmission.Claim claim,
    V8QuiescedLocalPair.VolumeCut[] pins, V8PairVerificationBudget budget, IPAddress address, int port,
    bool normalHttps, string[] allowedHosts, string certificatePath, string? certificatePassword, LocalStorageProvider storage)
{
    internal const string OwnerMode = "verified-normal-local-writer-v1";
    // Explicit bounded reservations for the admitted writer only. A retained
    // completed draft is still charged; no automatic deletion or quota credit.
    internal const int RetainedInitialRootLimit = 4;
    internal static V8SequentialWriteLimits SequentialLimits { get; } = new(
        V8SequentialSavePreparation.MaxPlainLength,
        RetainedInitialRootLimit * V8SequentialStagingService.MaxReservedBytesPerVolume,
        maxStreamedInitialRoots: RetainedInitialRootLimit);
    internal static V8InitialOverlayWriteLimits InitialOverlayLimits { get; } = new(
        V8SequentialSavePreparation.MaxPlainLength, 16,
        RetainedInitialRootLimit * V8InitialOverlayWriteLimits.Charge(V8SequentialSavePreparation.MaxPlainLength, 16),
        maxDrafts: RetainedInitialRootLimit);

    internal Guid DeploymentId => claim.Active.DeploymentId;
    internal V8SequentialWriterDrain Drain => claim.Drain;
    internal int Port => port;
    internal IPAddress Address => address;
    internal bool IsNormalHttps => normalHttps;
    internal bool HostAllowed(string host) => !normalHttps || allowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);
    internal string CertificatePath => certificatePath;
    internal string? CertificatePassword => certificatePassword;
    internal LocalStorageProvider Storage => storage;
    internal AppDbContext Open() => V8LocalWriterAdmission.Open(claim.Root, readOnly: false);

    internal static async Task<V8NormalLocalWriteServing?> TryPrepareAsync(IConfiguration configuration, CistaNasOptions options,
        CancellationToken ct = default)
    {
        var local = options.V8.NormalLocalWriteServing;
        var general = options.V8.NormalHttpsWriteServing;
        if (local.Enabled && general.Enabled) throw new InvalidOperationException("Select exactly one isolated V8 writer transport.");
        bool normalHttps = general.Enabled;
        var mode = normalHttps ? general : local;
        if (!mode.Enabled) return null;
        int port = normalHttps ? mode.ListenPort : mode.LoopbackPort;
        IPAddress address = IPAddress.Loopback;
        string[] hosts = [];
        if (normalHttps)
        {
            if (!IPAddress.TryParse(mode.ListenAddress, out var selected))
                throw new InvalidOperationException("An explicit unicast direct HTTPS listening address is required.");
            if (selected.IsIPv4MappedToIPv6) selected = selected.MapToIPv4();
            if (selected.Equals(IPAddress.Any) || selected.Equals(IPAddress.IPv6Any) || selected.Equals(IPAddress.Broadcast)
                || selected.IsIPv6Multicast || selected.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                && selected.GetAddressBytes()[0] is >= 224 and <= 239)
                throw new InvalidOperationException("An explicit unicast direct HTTPS listening address is required.");
            address = selected;
            hosts = (configuration["AllowedHosts"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (hosts.Length is < 1 or > 16 || hosts.Any(h => Uri.CheckHostName(h) == UriHostNameType.Unknown))
                throw new InvalidOperationException("An explicit non-wildcard HTTPS host allowlist is required.");
        }
        if (options.V8.NormalReadServing.Enabled || !mode.PreviousWritersStopped || options.V8.DeploymentId == Guid.Empty
            || options.Storage.Provider != "local" || !options.Storage.EnableImmutableCreate || options.Database.Provider != "sqlite"
            || options.Backup.Enabled || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || options.V8.PasswordVaultEnabled || options.V8.EnrollmentEnabled || options.V8.ReceiverSlotManagementEnabled
            || System.Text.Encoding.UTF8.GetByteCount(options.Jwt.SigningKey ?? "") < 32
            || configuration.GetSection("PrivateV8OwnerPair").Exists() || configuration.GetSection("Kestrel:Endpoints").Exists()
            || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || configuration.GetValue<bool>("v7-restore-keys") || options.Network.SchemeMode != "https-redirect"
            || options.TrustedProxies.Count != 0 || port is < 1024 or > 65535
            || !Path.IsPathFullyQualified(mode.CertificatePath))
            throw new InvalidOperationException("The local V8 writer requires an explicit isolated prepared SQLite/immutable local HTTPS pair.");
        string cert = Path.GetFullPath(mode.CertificatePath);
        V8NormalReadAdmission.RejectLink(cert);
        if (!File.Exists(cert)) throw new InvalidDataException("The configured HTTPS TLS certificate is unavailable.");
        using (var tls = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(cert, mode.CertificatePassword))
            if (!tls.HasPrivateKey || tls.NotBefore.ToUniversalTime() > DateTime.UtcNow || tls.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
                throw new InvalidDataException("The configured HTTPS TLS certificate is invalid.");
        string root = V8NormalReadAdmission.RequireDirectory(options.DataRoot);
        string database = Path.Combine(root, V8QuiescedLocalPair.DatabaseFile);
        if (string.IsNullOrWhiteSpace(options.Database.ConnectionString) || !Path.IsPathFullyQualified(options.Database.ConnectionString)
            || !Path.GetFullPath(options.Database.ConnectionString).Equals(database,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new InvalidDataException("The exact prepared working V8 SQLite path is required.");
        if (mode.Volumes.Count is < 1 or > V8QuiescedLocalPair.MaxPairedVolumes
            || mode.Volumes.Any(v => v.VolumeId == Guid.Empty || v.Epoch != 1 || v.OwnerId.Length is < 1 or > 256
                || v.OwnerFingerprint.Length != 64 || !v.OwnerFingerprint.All(Uri.IsHexDigit)))
            throw new InvalidDataException("The complete independent owner pin set is required.");
        var pins = mode.Volumes.Select(v => new V8QuiescedLocalPair.VolumeCut(
            new(options.V8.DeploymentId, v.VolumeId, v.Epoch, 0), new(v.OwnerId, v.OwnerFingerprint.ToUpperInvariant()))).ToArray();
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
            TimeSpan.FromSeconds(mode.VerificationTimeoutSeconds));
        var cuts = await V8LocalWriterAdmission.ReadCurrentPinnedCutsAsync(root, pins, ct);
        var claim = await V8LocalWriterAdmission.TryAcquireStoppedAsync(root, cuts, mode.PreviousWritersStopped, budget, ct)
            ?? throw new InvalidOperationException("The matching closed local V8 writer admission was refused.");
        var storage = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(Path.Combine(root, V8QuiescedLocalPair.ObjectsDirectory)), true);
        return new(claim, pins, budget, address, port, normalHttps, hosts, cert, mode.CertificatePassword, storage);
    }

    // Only call after the host's graceful stop; errors, cancellation, crash or
    // unverifiable pending saves must leave the durable active claim untouched.
    internal async Task CloseAfterHostStoppedAsync(CancellationToken ct)
    {
        await Drain.StopAndDrainAsync(ct);
        var final = await V8LocalWriterAdmission.ReadCurrentPinnedCutsAsync(claim.Root, pins, ct);
        if (!await V8LocalWriterAdmission.TryCloseAfterDrainingAsync(claim, final, budget, ct))
            throw new InvalidOperationException("The exact drained V8 writer claim could not be closed.");
    }
}
