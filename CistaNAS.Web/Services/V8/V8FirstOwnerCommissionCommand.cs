using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Offline first-volume commissioning. No endpoint, no writer claim,
/// no key recovery, no migration, and no trust in a self-reported server pin.
/// Inputs are public signed wrap and a separately independently confirmed owner pin.</summary>
internal static class V8FirstOwnerCommissionCommand
{
    internal const string Name = "--v8-commission-first-postgresql-owner";
    private const string Stop = "--confirm-all-writers-stopped-and-drained", Draft = "--signed-initial-json",
        Pin = "--independent-owner-pin-json", Compatible = "--allow-compatible-s3";
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, AllowDuplicateProperties = false, MaxDepth = 8 };
    private sealed record IndependentPin(Guid DeploymentId, string OwnerId, string Fingerprint);

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is [_, "--help"])
        {
            Console.WriteLine($"{Name} {Draft} <absolute-path> {Pin} <absolute-path> {Stop} [{Compatible}]");
            Console.WriteLine("Supply a separately verified public owner pin and exact locally signed initial wrap. No passwords on disk or command line. After commissioning, retain an independent stopped backup and use the existing writer prepare command before normal serving.");
            return 0;
        }
        if (args.Length == 0 || args[0] != Name) return Refuse("InvalidArguments", 2);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is Stop or Compatible) { if (!flags.Add(arg)) return Refuse("InvalidArguments", 2); continue; }
            if (arg is not (Draft or Pin) || ++i >= args.Length || !Path.IsPathFullyQualified(args[i]) || !fields.TryAdd(arg, args[i]))
                return Refuse("InvalidArguments", 2);
        }
        if (!flags.Contains(Stop) || !fields.ContainsKey(Draft) || !fields.ContainsKey(Pin)) return Refuse("ExplicitStopAndPublicDraftPinRequired", 3);
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += handler;
        try
        {
            var declared = await ReadAsync<IndependentPin>(fields[Pin], 2048, cancel.Token);
            var signed = await ReadAsync<V8SignedOwnerVolumeBootstrap>(fields[Draft], 8192, cancel.Token);
            if (declared is null || signed?.Proof?.Scope is not { } scope || declared.DeploymentId == Guid.Empty
                || declared.DeploymentId != scope.DeploymentId || declared.OwnerId != scope.OwnerId
                || !V8ContactIdentity.IsUserId(declared.OwnerId) || declared.Fingerprint is not { Length: 64 }
                || !declared.Fingerprint.All(Uri.IsHexDigit) || scope.VolumeId == Guid.Empty)
                return Refuse("InvalidPublicDraftOrIndependentPin", 2);
            var options = new ConfigurationBuilder().AddEnvironmentVariables().Build().GetSection("CistaNas").Get<CistaNasOptions>()
                ?? throw new InvalidDataException("Explicit target configuration required.");
            if (V8MixedStorageConfiguration.HasConfiguration(options.V8.NormalPostgreSqlWriteServing.MixedLegacy))
                return Refuse("MixedFirstOwnerRequiresIsolatedHttpsCommission", 2);
            var storage = options.Storage;
            if (!string.Equals(options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(storage.Provider, "s3", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(storage.BucketOrContainer) || string.IsNullOrWhiteSpace(storage.PathPrefix)
                || storage.PathPrefix.Trim('/').Length == 0 || storage.PathPrefix != storage.PathPrefix.Trim()
                || !storage.EnableImmutableCreate || !storage.S3ConditionalRequests.PutIfNoneMatch || !storage.S3ConditionalRequests.PutIfMatch
                || (!string.IsNullOrEmpty(storage.EndpointOverride) != flags.Contains(Compatible))
                || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
                || options.V8.DeploymentId != Guid.Empty && options.V8.DeploymentId != declared.DeploymentId)
                return Refuse("ExplicitUnclaimedPostgreSqlS3Required", 2);
            if (storage.EndpointOverride is { Length: > 0 } endpoint && (!Uri.TryCreate(endpoint, UriKind.Absolute, out var parsed)
                || parsed.Scheme is not ("https" or "http") || parsed.UserInfo.Length != 0 || parsed.Query.Length != 0 || parsed.Fragment.Length != 0))
                return Refuse("InvalidEndpoint", 2);
            if (string.IsNullOrWhiteSpace(options.Database.ConnectionString)) return Refuse("ExplicitDatabaseRequired", 2);
            var pg = new NpgsqlConnectionStringBuilder(options.Database.ConnectionString) { Pooling = false };
            if (string.IsNullOrWhiteSpace(pg.Database) || string.IsNullOrWhiteSpace(pg.Host)) return Refuse("ExplicitDatabaseRequired", 2);
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(pg.ConnectionString,
                m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
            if (!(await db.Database.GetAppliedMigrationsAsync(cancel.Token)).SequenceEqual(db.Database.GetMigrations()))
                return Refuse("CurrentSchemaRequired", 3);
            await using var provider = new S3StorageProvider(storage.BucketOrContainer!, storage.RegionOrConnectionString ?? "us-east-1",
                storage.EndpointOverride, storage.PathPrefix, storage.S3ConditionalRequests, true);
            await V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(provider, cancel.Token);
            if (await provider.ExistsAsync(CanonicalStorageAdmission.Key, cancel.Token))
                return Refuse("ExistingCanonicalStorageClaim", 3);
            var pin = new V8SlotSignerPin(declared.OwnerId, declared.Fingerprint.ToUpperInvariant());
            var result = await new V8VolumeBootstrap(db).CreateFirstSignedAsync(declared.DeploymentId, declared.OwnerId, scope.VolumeId, pin, signed, cancel.Token);
            if (result is not (V8BootstrapResult.Created or V8BootstrapResult.AlreadyCreated)) return Refuse("ExactFirstOwnerCommissionRefused", 3);
            Console.WriteLine(JsonSerializer.Serialize(new { commissioned = true, replay = result == V8BootstrapResult.AlreadyCreated,
                deploymentId = declared.DeploymentId, volumeId = scope.VolumeId, writerAdmitted = false, httpStarted = false }));
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NpgsqlException or InvalidDataException
            or InvalidOperationException or ArgumentException or TimeoutException or NotSupportedException or JsonException
            or OperationCanceledException or DbUpdateException or Amazon.Runtime.AmazonServiceException or Amazon.Runtime.AmazonClientException)
        { return Refuse("CommissionUnavailableOrUncertain", 3); }
        finally { Console.CancelKeyPress -= handler; }
    }
    private static async Task<T?> ReadAsync<T>(string path, int maxBytes, CancellationToken ct) where T : class
    {
        V8NormalReadAdmission.RejectLink(path);
        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length < 1 || input.Length > maxBytes) throw new InvalidDataException("Public commissioning file exceeds its bound.");
        byte[] bytes = new byte[(int)input.Length]; await input.ReadExactlyAsync(bytes, ct);
        if (input.ReadByte() != -1) throw new InvalidDataException("Public commissioning file changed.");
        return JsonSerializer.Deserialize<T>(bytes, Strict);
    }
    private static int Refuse(string reason, int code) { Console.Error.WriteLine(reason); return code; }
}
