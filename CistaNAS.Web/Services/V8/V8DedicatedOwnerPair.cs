using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Private first local lifecycle: two separately verified pairs, never startup migration,
// writer routes or legacy backup tasks. Source remains detached and is never used for auth.
internal sealed class V8DedicatedOwnerPair(FileStream lease, int port, string certPath,
    Guid deploymentId, LocalStorageProvider storage) : IAsyncDisposable
{
    private const string Marker = V8QuiescedLocalPair.DedicatedWorkMarker;
    internal int Port { get; } = port;
    internal string CertificatePath { get; } = certPath;
    internal Guid DeploymentId { get; } = deploymentId;
    internal LocalStorageProvider Storage { get; } = storage;

    internal static async Task<V8DedicatedOwnerPair?> TryPrepareAsync(IConfiguration configuration,
        CistaNasOptions options)
    {
        var profile = configuration.GetSection("PrivateV8OwnerPair");
        if (!profile.GetValue<bool>("Enabled"))
        {
            RefuseDedicatedRoot(options.DataRoot);
            if (options.Database.Provider == "sqlite" && options.Database.ConnectionString is { Length: > 0 } path)
                RefuseDedicatedRoot(Path.GetDirectoryName(Path.GetFullPath(path))!);
            return null;
        }

        if (!OperatingSystem.IsLinux() || options.Storage.Provider != "local" || options.Database.Provider != "sqlite"
            || options.Backup.Enabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || options.V8.PasswordVaultEnabled || options.V8.ReceiverSlotManagementEnabled
            || configuration.GetSection("Kestrel:Endpoints").Exists())
            throw new InvalidOperationException("The dedicated pair requires isolated local SQLite and loopback HTTPS.");

        if (profile.GetValue<bool>("NamedLoopback")
            && !string.Equals(configuration["AllowedHosts"], "localhost", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The dedicated hostname profile requires the single exact localhost host.");

        string anchor = FullPrivateDirectory(profile["Workspace"]);
        string source = Path.Combine(anchor, "source-pair");
        string work = Path.Combine(anchor, "serve-pair");
        string cert = Path.Combine(anchor, "tls.pfx");
        if (!Directory.Exists(source) || !File.Exists(cert) || IsLink(source) || IsLink(cert)
            || IsLink(work) || !File.Exists(Path.Combine(source, V8QuiescedLocalPair.DatabaseFile))
            || !Directory.Exists(Path.Combine(source, V8QuiescedLocalPair.ObjectsDirectory)))
            throw new InvalidOperationException("The verified detached source and private HTTPS certificate are required.");
        if (profile.GetValue<int>("Port") is not (>= 1024 and <= 65535) || options.V8.DeploymentId == Guid.Empty
            || !Guid.TryParse(profile["Volume"], out var volume) || volume == Guid.Empty
            || profile.GetValue<int>("Epoch") != 1 || profile.GetValue<long>("CatalogRevision") is < 1 or > V8PairedSnapshotVerifier.MaxReceipts
            || profile["Owner"] is not { Length: > 0 } owner || profile["OwnerFingerprint"] is not { Length: 64 } fingerprint
            || fingerprint.Any(c => !Uri.IsHexDigit(c)))
            throw new InvalidOperationException("Independent exact pair and owner coordinates are required.");
        string leasePath = Path.Combine(anchor, "serve-pair.lock");
        if (IsLink(leasePath)) throw new InvalidOperationException("A local working lease may not be a link.");
        var handle = new FileStream(leasePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            var expected = new V8ExpectedSnapshot(options.V8.DeploymentId, volume, 1,
                profile.GetValue<long>("CatalogRevision"));
            var pin = new V8SlotSignerPin(owner, fingerprint.ToUpperInvariant());
            var budget = new V8PairVerificationBudget(
                profile.GetValue<long?>("VerificationMaxCiphertextBytes") ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
                TimeSpan.FromSeconds(profile.GetValue<int?>("VerificationTimeoutSeconds") ?? 60));
            if (!Directory.Exists(work))
            {
                await V8QuiescedLocalPair.CopyDedicatedWorkAsync(Path.Combine(source, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(source, V8QuiescedLocalPair.ObjectsDirectory), work, expected, pin, budget: budget);
            }
            else if (!File.Exists(Path.Combine(work, Marker)) || IsLink(Path.Combine(work, Marker)))
                throw new InvalidOperationException("Refusing a pre-existing unrecognized working directory.");
            string database = Path.Combine(work, V8QuiescedLocalPair.DatabaseFile);
            string objects = Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory);
            if (!File.Exists(database) || IsLink(database) || !Directory.Exists(objects) || IsLink(objects))
                throw new InvalidOperationException("Dedicated working pair is incomplete.");
            var bytes = new LocalStorageProvider(objects, enableImmutableCreate: true);
            var readOnly = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(new SqliteConnectionStringBuilder
                { DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()).Options;
            await using (var db = new AppDbContext(readOnly))
            {
                if (await db.Users.CountAsync() != 1 || !await db.Users.AnyAsync(x => x.Id == owner)
                    || await db.V8VolumeAuthorities.CountAsync() != 1)
                    throw new InvalidOperationException("Dedicated working pair is not a single owner and volume.");
                await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, bytes, expected, pin, budget: budget);
            }
            options.DataRoot = work;
            options.Database.ConnectionString = database;
            return new(handle, profile.GetValue<int>("Port"), cert, options.V8.DeploymentId, bytes);
        }
        catch
        {
            await handle.DisposeAsync();
            throw;
        }
    }

    private static string FullPrivateDirectory(string? path)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path))
            throw new ArgumentException("An absolute private workspace is required.");
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (!Directory.Exists(full) || IsLink(full)
            || (File.GetUnixFileMode(full) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new ArgumentException("The workspace must be a private ordinary directory.");
        for (DirectoryInfo? part = new(full); part is not null; part = part.Parent)
            if (part.LinkTarget is not null)
                throw new ArgumentException("Workspace ancestors must not be symbolic links.");
        return full;
    }

    private static bool IsLink(string path) => new FileInfo(path).LinkTarget is not null
        || new DirectoryInfo(path).LinkTarget is not null;

    private static void RefuseDedicatedRoot(string directory)
    {
        if (File.Exists(Path.Combine(directory, Marker)))
            throw new InvalidOperationException("Use the dedicated read-only Program profile for this pair.");
    }

    public ValueTask DisposeAsync() => lease.DisposeAsync();
}
