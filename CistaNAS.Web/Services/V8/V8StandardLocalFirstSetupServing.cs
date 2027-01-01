using System.Net;
using System.Security.Cryptography.X509Certificates;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// A loopback-only initial setup session, never a file writer. The empty
// binding and exact setup intent survive clean restarts, while the independently
// confirmed owner pin is an explicit second-stage input.
internal sealed class V8StandardLocalFirstSetupServing(V8StandardLocalStorageLayout layout,
    LocalStorageProvider legacy, LocalStorageProvider objects, V8StandardLocalEmptyLifecycle.Claim claim,
    V8SlotSignerPin? pin, string backupRoot, V8PairVerificationBudget budget, int port, string certificate,
    string? certificatePassword, string[] allowedHosts)
{
    internal const string OwnerMode = "verified-standard-local-first-setup-v1";
    internal Guid DeploymentId => claim.Active.DeploymentId;
    internal V8SequentialWriterDrain Drain => claim.Drain;
    internal int Port => port;
    internal string CertificatePath => certificate;
    internal string? CertificatePassword => certificatePassword;
    internal LocalStorageProvider Storage => objects;
    internal bool CanSetupAccount => pin is null;
    internal bool HostAllowed(string host) => allowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);

    internal async Task<bool> ConfirmActiveAsync(CancellationToken ct)
    {
        V8StandardLocalSetupIntent.RequireExact(layout);
        await using var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true);
        byte[] exact = V8StandardLocalBindingGate.Encode(claim.Active);
        var row = await V8StandardLocalEmptyLifecycle.Rows(db).SingleOrDefaultAsync(ct);
        return row is not null && exact.AsSpan().SequenceEqual(V8StandardLocalBindingGate.Encode(row))
            && await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(legacy, objects, exact, ct);
    }

    internal Task<V8BootstrapResult> CreateFirstAsync(V8VolumeBootstrap bootstrap, string owner, Guid volume,
        V8IdentityEnrollment? enrollment, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct)
        => pin is null || pin.UserId != owner ? Task.FromResult(V8BootstrapResult.Invalid)
            : bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                new(claim, layout, legacy, objects), owner, volume, pin, enrollment, request, ct);

    internal Task<V8SignedOwnerVolumeBootstrap?> ReadFirstAsync(V8VolumeBootstrap bootstrap, string owner,
        Guid volume, CancellationToken ct)
        => pin is null || pin.UserId != owner ? Task.FromResult<V8SignedOwnerVolumeBootstrap?>(null)
            : bootstrap.ReadVerifiedCreationAsync(DeploymentId, volume, pin, ct);

    internal static async Task<V8StandardLocalFirstSetupServing?> TryPrepareAsync(IConfiguration configuration,
        CistaNasOptions options, CancellationToken ct = default)
    {
        var standard = options.V8.StandardLocal;
        var mode = standard.FirstSetup;
        if (!mode.Enabled) return null;
        if (!mode.PreviousWritersStopped || !Path.IsPathFullyQualified(options.DataRoot)
            || !options.Database.Provider.Equals("sqlite", StringComparison.OrdinalIgnoreCase)
            || !options.Storage.Provider.Equals("local", StringComparison.OrdinalIgnoreCase)
            || standard.VolumePins.Count != 0 || options.V8.NormalReadServing.Enabled
            || options.V8.NormalLocalWriteServing.Enabled || options.V8.NormalHttpsWriteServing.Enabled
            || options.V8.NormalPostgreSqlWriteServing.Enabled || options.V8.FirstOwnerCommissionServing.Enabled
            || options.V8.EnrollmentEnabled || options.V8.ReceiverSlotManagementEnabled || options.V8.PasswordVaultEnabled
            || options.Backup.Enabled || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || configuration.GetSection("PrivateV8OwnerPair").Exists() || configuration.GetSection("Kestrel:Endpoints").Exists()
            || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || configuration.GetValue<bool>("v7-restore-keys") || options.Network.SchemeMode != "https-redirect"
            || options.TrustedProxies.Count != 0 || System.Text.Encoding.UTF8.GetByteCount(options.Jwt.SigningKey ?? "") < 32
            || mode.LoopbackPort is < 1024 or > 65535 || !Path.IsPathFullyQualified(mode.CertificatePath))
            throw new InvalidDataException("Fresh standard local setup requires stopped SQLite/local locations, isolated loopback HTTPS and no other serving profile.");
        var hosts = (configuration["AllowedHosts"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (hosts.Length is < 1 or > 2 || hosts.Any(h => h != "127.0.0.1" && !h.Equals("localhost", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Use only the explicit IPv4 loopback HTTPS host allowlist.");
        V8SlotSignerPin? pin = null;
        if (mode.OwnerId.Length != 0 || mode.OwnerFingerprint.Length != 0)
        {
            if (!V8ContactIdentity.IsUserId(mode.OwnerId) || mode.OwnerFingerprint is not { Length: 64 } || !mode.OwnerFingerprint.All(Uri.IsHexDigit))
                throw new InvalidDataException("The complete independently confirmed first-owner pin is required.");
            pin = new(mode.OwnerId, mode.OwnerFingerprint.ToUpperInvariant());
        }
        if (mode.ConfirmNewLocations && (pin is not null || options.V8.DeploymentId != Guid.Empty))
            throw new InvalidDataException("First create a fresh deployment and account; independently confirm the actual owner pin before commissioning.");
        string cert = Path.GetFullPath(mode.CertificatePath);
        V8NormalReadAdmission.RejectLink(cert);
        using (var tls = X509CertificateLoader.LoadPkcs12FromFile(cert, mode.CertificatePassword))
            if (!tls.HasPrivateKey || tls.NotBefore.ToUniversalTime() > DateTime.UtcNow || tls.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
                throw new InvalidDataException("Invalid HTTPS certificate.");
        var layout = V8StandardLocalStorageLayout.Resolve(options);
        // Only the exact ordinary default DB layout is commissioned here.
        if (!SamePath(layout.DatabasePath, Path.Combine(layout.LegacyRoot, "cista.db")))
            throw new InvalidDataException("Fresh setup requires the ordinary local SQLite location.");
        string parent = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(layout.LegacyRoot)!);
        string backup = Path.GetFullPath(standard.BackupRoot ?? Path.Combine(parent, Path.GetFileName(layout.LegacyRoot) + ".v8-pairs"));
        string intentPath = V8StandardLocalSetupIntent.IntentPath(layout.LegacyRoot)!;
        if (standard.BackupRoot is not null && !Path.IsPathFullyQualified(standard.BackupRoot)
            || new[] { layout.LegacyRoot, layout.V8Root, layout.DatabasePath, intentPath }.Any(x =>
                V8NormalReadAdmission.Within(x, backup) || V8NormalReadAdmission.Within(backup, x)))
            throw new InvalidDataException("Use a separate absolute backup location.");
        V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(backup)!);
        V8NormalReadAdmission.RejectLink(backup);
        if (File.Exists(backup) || mode.ConfirmNewLocations && Directory.Exists(backup))
            throw new InvalidDataException("Fresh setup requires a new independent backup location.");
        var budget = new V8PairVerificationBudget(standard.VerificationMaxCiphertextBytes ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
            TimeSpan.FromSeconds(standard.VerificationTimeoutSeconds));
        if (mode.ConfirmNewLocations)
        {
            V8StandardLocalSetupIntent.CreateNew(layout);
            Directory.CreateDirectory(layout.LegacyRoot);
            Directory.CreateDirectory(layout.V8Root);
            V8NormalReadAdmission.RequireDirectory(layout.LegacyRoot);
            V8NormalReadAdmission.RequireDirectory(layout.V8Root);
            using (var exclusive = new FileStream(layout.DatabasePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                exclusive.Flush(flushToDisk: true);
        }
        else
        {
            V8StandardLocalSetupIntent.RequireExact(layout);
            V8NormalReadAdmission.RequireDirectory(layout.LegacyRoot);
            V8NormalReadAdmission.RequireDirectory(layout.V8Root);
            if (!File.Exists(layout.DatabasePath)) throw new InvalidDataException("The prepared database is missing.");
        }
        var legacy = new LocalStorageProvider(layout.LegacyRoot, true);
        var objects = new LocalStorageProvider(layout.V8Root, true);
        await using var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: false);
        V8StandardLocalEmptyLifecycle.Claim claim;
        if (mode.ConfirmNewLocations)
        {
            await db.Database.MigrateAsync(ct);
            await RequireCleanLegacyAsync(layout, db, bound: false, ct);
            claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(layout, legacy, objects, db, true, ct);
        }
        else
        {
            if (!(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(db.Database.GetMigrations()))
                throw new InvalidDataException("Current exact setup schema required; no automatic setup repair.");
            await RequireCleanLegacyAsync(layout, db, bound: true, ct);
            var previous = await V8StandardLocalEmptyLifecycle.Rows(db).SingleAsync(ct);
            if (options.V8.DeploymentId != Guid.Empty && previous.DeploymentId != options.V8.DeploymentId
                || pin is not null && !await db.Users.AsNoTracking().AnyAsync(u => u.Id == pin.UserId, ct))
                throw new InvalidDataException("The independently confirmed setup account or deployment differs.");
            claim = await V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(layout, legacy, objects, db, true, ct);
        }
        return new(layout, legacy, objects, claim, pin, backup, budget, mode.LoopbackPort, cert, mode.CertificatePassword, hosts);
    }

    internal async Task CloseAfterHostStoppedAsync(CancellationToken ct)
    {
        await Drain.StopAndDrainAsync(ct);
        if (!await ConfirmActiveAsync(ct)) throw new InvalidDataException("The exact setup claim changed.");
        await using var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: false);
        await RequireCleanLegacyAsync(layout, db, bound: true, ct);
        var volumes = await db.V8VolumeAuthorities.AsNoTracking().Take(2).ToArrayAsync(ct);
        if (volumes.Length == 0)
        {
            await V8StandardLocalEmptyLifecycle.CloseEmptyAsync(claim, layout, legacy, objects, db, ct);
            return;
        }
        if (pin is null || volumes.Length != 1 || volumes[0] is not { CatalogRevision: 0, ProtocolVersion: 8, KeyEpoch: 1, IsRetired: false } first
            || first.DeploymentId != DeploymentId || first.OwnerId != pin.UserId
            || await new V8VolumeBootstrap(db).ReadVerifiedCreationAsync(DeploymentId, first.VolumeId, pin, ct) is null)
            throw new InvalidDataException("Only the independently verified first signed volume can close setup.");
        V8NormalReadAdmission.RejectLink(backupRoot);
        Directory.CreateDirectory(backupRoot);
        V8NormalReadAdmission.RequireDirectory(backupRoot);
        await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, layout, legacy, objects, db,
            [new(new(DeploymentId, first.VolumeId, 1, 0), pin)], Path.Combine(backupRoot, "initial-" + Guid.NewGuid().ToString("N")), budget, ct);
    }

    private static bool SamePath(string a, string b) => string.Equals(a, b,
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static async Task RequireCleanLegacyAsync(V8StandardLocalStorageLayout layout, AppDbContext db, bool bound, CancellationToken ct)
    {
        var allowed = new[] { layout.DatabasePath, layout.DatabasePath + "-wal", layout.DatabasePath + "-shm",
            layout.DatabasePath + "-journal" };
        foreach (string entry in Directory.EnumerateFileSystemEntries(layout.LegacyRoot))
        {
            V8NormalReadAdmission.RejectLink(entry);
            string name = Path.GetFileName(entry);
            if (!File.Exists(entry) || !allowed.Any(x => SamePath(x, entry))
                && !(bound && (name == V8WriterStorageAdmission.Key || name == V8WriterStorageAdmission.Key + ".lock")))
                throw new InvalidDataException("Existing legacy data requires separate stopped upgrade, not fresh setup.");
        }
        var knownTables = db.Model.GetEntityTypes().Select(e => e.GetTableName()).OfType<string>()
            .Concat(["__EFMigrationsHistory", "__EFMigrationsLock", "sqlite_sequence"]).ToHashSet(StringComparer.Ordinal);
        var connection = db.Database.GetDbConnection();
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table'";
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
                if (!knownTables.Contains(reader.GetString(0)))
                    throw new InvalidDataException("Unknown database tables require stopped verification, not fresh setup.");
        }
        finally { await db.Database.CloseConnectionAsync(); }
        if (await db.Groups.AnyAsync(ct) || await db.GroupMembers.AnyAsync(ct)
            || await db.Set<E2eeCatalogImport>().AnyAsync(ct) || await db.Set<E2eeCatalogImportedEntry>().AnyAsync(ct)
            || await db.Set<E2eeCatalogImportedChunk>().AnyAsync(ct) || await db.Set<E2eeCatalogSaveReceipt>().AnyAsync(ct)
            || await db.Set<ServerVolumePasswordWrapRecord>().AnyAsync(ct) || await db.Set<ServerVolumePasswordWrapImportMarker>().AnyAsync(ct)
            || await db.Set<ServerVolumeCanonicalDeploymentRecord>().AnyAsync(ct)
            || await db.Users.Take(2).CountAsync(ct) > (bound ? 1 : 0)
            || await db.Users.AnyAsync(u => u.PublicKey != null || u.EcdhIdentitySalt != null, ct))
            throw new InvalidDataException("Existing legacy/account authority is not a demonstrably fresh setup.");
    }
}
