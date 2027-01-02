using System.Globalization;
using System.Text.Json;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Offline PG/S3 admission operator. Never starts an HTTP host, migrates a
/// DB except for the explicit one-version stopped slot-history upgrade, never
/// runs pg_restore, stops processes, removes a marker, or deletes retained data.
/// Credentials come from environment/configured AWS credential chain, not arguments.
/// Independent restoration and stopped/drained provider I/O are operator assertions.</summary>
internal static class V8PostgreSqlWriterOperatorCommand
{
    internal const string Prepare = "--v8-prepare-stopped-postgresql-writer";
    internal const string Inspect = "--v8-inspect-stopped-postgresql-writer";
    internal const string VerifyDetachedCopy = "--v8-verify-detached-postgresql-copy";
    internal const string Close = "--v8-close-stopped-postgresql-writer";
    internal const string UpgradeSlotHistory = "--v8-upgrade-stopped-postgresql-slot-history";
    internal const string ResumeSlotHistory = "--v8-resume-stopped-postgresql-slot-history";
    private const string UpgradeIntent = "--upgrade-intent";
    private const string Stop = "--confirm-all-writers-stopped-and-drained";
    private const string Retain = "--confirm-source-retained", Restored = "--confirm-retained-db-restored-from-dump";
    private const string Compatible = "--qualify-compatible-s3";
    private const string ConfirmCompatibleEndpoint = "--confirm-compatible-s3-endpoint";
    private const string Bytes = "--max-ciphertext-bytes", Seconds = "--verification-timeout-seconds";
    private const string WriterId = "--expected-writer-id", Revision = "--expected-revision";
    private const string Pair = "--retained-pair", Cuts = "--cuts-json", PriorCuts = "--prior-cuts-json";
    internal static bool IsCommand(string arg) => arg is Prepare or Inspect or Close or UpgradeSlotHistory or ResumeSlotHistory or VerifyDetachedCopy;

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || !IsCommand(args[0])) return Refuse("InvalidArguments", 2);
        string action = args[0];
        bool upgrade = action is UpgradeSlotHistory or ResumeSlotHistory;
        bool verifyCopy = action == VerifyDetachedCopy;
        string[] required = action == Inspect ? [] : action == Prepare ? [Pair, Cuts] :
            verifyCopy ? [Pair, Cuts, Revision] : upgrade ? [Pair, Cuts, UpgradeIntent] : [Pair, Cuts, WriterId, Revision];
        if (args is [_, "--help"])
        {
            Console.WriteLine($"{action} {string.Join(" ", required.Select(f => f + " <value>"))} {Stop}" +
                (action == Inspect ? "" : $" {Retain} {Restored} [{(verifyCopy ? ConfirmCompatibleEndpoint : Compatible)}] [{Bytes} <bytes> {Seconds} <seconds>]" + (action == Close ? $" [{PriorCuts} <absolute-path>]" : "")));
            Console.WriteLine("Configure target CistaNas__Database__Provider=postgresql, CistaNas__Database__ConnectionString and CistaNas__Storage__Provider=s3, BucketOrContainer, PathPrefix, RegionOrConnectionString, EndpointOverride, EnableImmutableCreate. Use AWS credential chain. Retained connection: CISTANAS_V8_RETAINED_PG_CONNECTION. Never pass credentials on the command line.");
            if (verifyCopy)
                Console.WriteLine("Verify an independently restored mixed copy against an exact retained closed revision. No DB or marker writes, no storage qualification, no admission, no HTTP host. This result cannot enable serving.");
            if (upgrade)
                Console.WriteLine("Independently restore the exact old closed dump into three separate PostgreSQL databases. In addition to CISTANAS_V8_RETAINED_PG_CONNECTION use CISTANAS_V8_UPGRADE_CANDIDATE_PG_CONNECTION and CISTANAS_V8_UPGRADE_PROJECTION_PG_CONNECTION. The commands require retained delta history and an independent intent path outside the retained pair. Initial upgrade requires an absent intent; explicit recovery requires the exact existing v2 intent and fresh independent old-schema restores. No writer starts.");
            return 0;
        }
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i++)
        {
            string key = args[i];
            if (key == Stop || action != Inspect && (key is Retain or Restored)
                || action != Inspect && !verifyCopy && key == Compatible || verifyCopy && key == ConfirmCompatibleEndpoint)
            { if (!flags.Add(key)) return Refuse("InvalidArguments", 2); continue; }
            if ((!required.Contains(key, StringComparer.Ordinal) && !(action != Inspect && (key is Bytes or Seconds)) && !(action == Close && key == PriorCuts))
                || ++i >= args.Length || string.IsNullOrWhiteSpace(args[i]) || args[i].StartsWith("--", StringComparison.Ordinal)
                || !fields.TryAdd(key, args[i])) return Refuse("InvalidArguments", 2);
        }
        if (!flags.Contains(Stop) || action != Inspect && (!flags.Contains(Retain) || !flags.Contains(Restored)))
            return Refuse("OperatorStopDrainRetentionOrRestoreNotConfirmed", 3);
        if (required.Any(k => !fields.ContainsKey(k)) || required.Where(k => k is Pair or Cuts or UpgradeIntent).Any(k => !Path.IsPathFullyQualified(fields[k]))
            || fields.TryGetValue(PriorCuts, out var priorFile) && !Path.IsPathFullyQualified(priorFile))
            return Refuse("InvalidArguments", 2);
        Guid writer = Guid.Empty, revision = Guid.Empty;
        if (action == Close && (!Guid.TryParseExact(fields[WriterId], "D", out writer) || writer == Guid.Empty
            || !Guid.TryParseExact(fields[Revision], "D", out revision) || revision == Guid.Empty)) return Refuse("InvalidArguments", 2);
        if (verifyCopy && (!Guid.TryParseExact(fields[Revision], "D", out revision) || revision == Guid.Empty))
            return Refuse("InvalidArguments", 2);
        var budget = V8PairVerificationBudget.Default;
        if (fields.ContainsKey(Bytes) || fields.ContainsKey(Seconds))
        {
            if (!fields.TryGetValue(Bytes, out string? max) || !fields.TryGetValue(Seconds, out string? seconds)
                || !long.TryParse(max, NumberStyles.None, CultureInfo.InvariantCulture, out long bytes)
                || !int.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out int limit)
                || bytes <= 0 || bytes > (1L << 40) || limit is < 1 or > 86400) return Refuse("InvalidArguments", 2);
            budget = new(bytes, TimeSpan.FromSeconds(limit));
        }
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += handler;
        try
        {
            // Environment only: do not implicitly consume a different appsettings
            // profile or migrate a database while resolving its connection.
            var options = new ConfigurationBuilder().AddEnvironmentVariables().Build().GetSection("CistaNas").Get<CistaNasOptions>()
                ?? throw new InvalidDataException("Explicit target configuration required.");
            var storage = options.Storage;
            var v8Location = V8MixedStorageConfiguration.ResolveV8(options);
            var mixedOptions = options.V8.NormalPostgreSqlWriteServing.MixedLegacy;
            if (!string.Equals(options.Database.Provider, "postgresql", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(storage.Provider, "s3", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(v8Location.Bucket) || string.IsNullOrWhiteSpace(v8Location.Prefix)
                || v8Location.Prefix.Trim('/').Length == 0 || v8Location.Prefix != v8Location.Prefix.Trim()
                || action != Inspect && (!storage.EnableImmutableCreate || !storage.S3ConditionalRequests.PutIfNoneMatch || !storage.S3ConditionalRequests.PutIfMatch)
                || action != Inspect && (!string.IsNullOrEmpty(storage.EndpointOverride) != flags.Contains(verifyCopy ? ConfirmCompatibleEndpoint : Compatible)))
                return Refuse("ExplicitQualifiedPostgreSqlS3ConfigurationRequired", 2);
            if (storage.EndpointOverride is { Length: > 0 } endpoint && (!Uri.TryCreate(endpoint, UriKind.Absolute, out var parsed)
                || parsed.Scheme is not ("https" or "http") || parsed.UserInfo.Length != 0 || parsed.Query.Length != 0 || parsed.Fragment.Length != 0))
                return Refuse("InvalidEndpoint", 2);
            await using var db = Open(options.Database.ConnectionString);
            await using var candidate = new S3StorageProvider(v8Location.Bucket, storage.RegionOrConnectionString ?? "us-east-1",
                storage.EndpointOverride, v8Location.Prefix, storage.S3ConditionalRequests, storage.EnableImmutableCreate);
            await using var legacy = mixedOptions.Enabled ? V8MixedStorageConfiguration.OpenLegacy(options) : null;
            V8MixedLegacyStorageSet? mixed = legacy is null ? null : new(legacy, null, V8MixedStorageConfiguration.Budget(mixedOptions));
            mixed?.ValidateLive(candidate);
            if (action == Inspect)
            {
                var read = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(db, candidate, cancel.Token, mixed);
                if (read is null) return Refuse("NoWriterAdmission", 3);
                Console.WriteLine(JsonSerializer.Serialize(new { deploymentId = read.Value.State.DeploymentId,
                    writerId = read.Value.State.WriterId, revision = read.Value.State.Revision, storageMatches = read.Value.Matches }));
                return read.Value.Matches ? 0 : 3;
            }
            var cuts = await V8StoppedBackupPairCommand.ReadCutsAsync(fields[Cuts], cancel.Token);
            if (cuts is null) return Refuse("InvalidCuts", 2);
            IReadOnlyList<V8QuiescedLocalPair.VolumeCut>? prior = null;
            if (fields.TryGetValue(PriorCuts, out var priorPath))
            {
                prior = await V8StoppedBackupPairCommand.ReadCutsAsync(priorPath, cancel.Token);
                if (prior is null) return Refuse("InvalidPriorCuts", 2);
            }
            string pair = V8NormalReadAdmission.RequireDirectory(fields[Pair]);
            string dump = Path.Combine(pair, V8QuiescedPostgreSqlPair.DumpFile);
            V8NormalReadAdmission.RejectLink(dump);
            if (!File.Exists(dump) || new FileInfo(dump).Length is < 5 or > (256L * 1024 * 1024)) return Refuse("RetainedDumpRequired", 2);
            await using (var input = File.OpenRead(dump))
            {
                byte[] magic = new byte[5]; await input.ReadExactlyAsync(magic, cancel.Token);
                if (!magic.AsSpan().SequenceEqual("PGDMP"u8)) return Refuse("RetainedDumpRequired", 2);
            }
            await using var retainedDb = Open(Environment.GetEnvironmentVariable("CISTANAS_V8_RETAINED_PG_CONNECTION"));
            var retained = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory)));
            if (mixed is not null)
                mixed = mixed with { Retained = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(Path.Combine(pair, "legacy-objects"))) };
            if (verifyCopy)
            {
                if (mixed is null || !options.V8.NormalPostgreSqlWriteServing.RequireSignedVolumeCreationProofs)
                    return Refuse("ExplicitStrictMixedDetachedCopyRequired", 3);
                int volumes = await V8PostgreSqlWriterAdmission.VerifyDetachedClosedMixedCopyAsync(
                    retainedDb, retained, db, candidate, cuts, revision, true, budget, mixed, cancel.Token);
                Console.WriteLine(JsonSerializer.Serialize(new { detachedCopyVerified = true, closedRevision = revision,
                    volumes, writerAdmissionGranted = false, ordinaryWriterStarted = false, normalReadServingStarted = false }));
                return 0;
            }
            if (upgrade)
            {
                if (!options.V8.NormalPostgreSqlWriteServing.RequireSignedVolumeCreationProofs
                    || V8NormalReadAdmission.Within(fields[UpgradeIntent], pair))
                    return Refuse("ExactRetainedPairAndIndependentUpgradeIntentRequired", 3);
                await using var upgradedDb = Open(Environment.GetEnvironmentVariable("CISTANAS_V8_UPGRADE_CANDIDATE_PG_CONNECTION"));
                await using var projectionDb = Open(Environment.GetEnvironmentVariable("CISTANAS_V8_UPGRADE_PROJECTION_PG_CONNECTION"));
                var history = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(Path.Combine(pair,V8RetainedDeltaHistorySupplement.ObjectsDirectory)));
                await V8PostgreSqlWriterAdmission.UpgradeSlotHistoryClosedAsync(db,candidate,retainedDb,upgradedDb,projectionDb,
                    retained,history,cuts,fields[UpgradeIntent],true,budget,flags.Contains(Compatible),mixed,cancel.Token,resumeExactIntent: action == ResumeSlotHistory);
                Console.WriteLine(JsonSerializer.Serialize(new { upgraded = true, resumed = action == ResumeSlotHistory, closed = true, volumes = cuts.Count,
                    ordinaryWriterStarted = false, retainedSourceUnchanged = true }));
                return 0;
            }
            if (action == Prepare)
                await V8PostgreSqlWriterAdmission.PrepareStoppedAsync(retainedDb, retained, db, candidate, cuts, true, budget,
                    cancel.Token, flags.Contains(Compatible), options.V8.NormalPostgreSqlWriteServing.RequireSignedVolumeCreationProofs, mixed);
            else if (!await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(db, candidate, retainedDb, retained,
                cuts, writer, revision, true, budget, cancel.Token, flags.Contains(Compatible), prior, options.V8.NormalPostgreSqlWriteServing.RequireSignedVolumeCreationProofs, mixed)) return Refuse("ExactFreshActivePairRequired", 3);
            Console.WriteLine(JsonSerializer.Serialize(new { prepared = action == Prepare, closed = action == Close,
                volumes = cuts.Count, ordinaryWriterStarted = false, retainedSourceUnchanged = true }));
            return 0;
        }
        catch (OperationCanceledException) { return Refuse("Cancelled", 3); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NpgsqlException or InvalidDataException
            or InvalidOperationException or ArgumentException or TimeoutException or NotSupportedException or JsonException
            or DbUpdateException or Amazon.Runtime.AmazonServiceException or Amazon.Runtime.AmazonClientException)
        { return Refuse("PairUnavailableOrUncertain", 3); }
        finally { Console.CancelKeyPress -= handler; }
    }

    private static AppDbContext Open(string? connection)
    {
        if (string.IsNullOrWhiteSpace(connection)) throw new InvalidDataException("PostgreSQL connection required.");
        var parsed = new NpgsqlConnectionStringBuilder(connection) { Pooling = false };
        if (string.IsNullOrWhiteSpace(parsed.Database) || string.IsNullOrWhiteSpace(parsed.Host)) throw new InvalidDataException("Explicit database and host required.");
        return new(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(parsed.ConnectionString,
            m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
    }
    private static int Refuse(string reason, int code) { Console.Error.WriteLine(reason); return code; }
}
