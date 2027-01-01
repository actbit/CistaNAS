using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Explicit stopped mixed capture. Creates a new retained pair and
/// populates only an explicitly named, independently checked empty restore DB.
/// Does not stop the host, acquire admission, delete existing data, select a
/// restore database automatically, or activate either database. Optional
/// initial preparation or exact-active close is explicit and uses the existing
/// independently verified admission primitives.</summary>
internal static class V8MixedStoppedPairCaptureCommand
{
    internal const string Name = "--v8-capture-stopped-mixed-postgresql-pair";
    private const string Stopped = "--confirm-all-writers-stopped-and-drained";
    private const string EmptyRestore = "--confirm-empty-independent-restore";
    private const string RetainHistory = "--include-retained-delta-history";
    private const string Prepare = "--prepare-closed-writer-admission";
    private const string CloseWriter = "--close-expected-writer-id", CloseRevision = "--close-expected-revision";
    private const long MaxDumpBytes = 256L * 1024 * 1024;
    private static readonly string[] Required = ["--pg-dump", "--pg-restore", "--output"];

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is [Name, "--help"])
        {
            Console.WriteLine($"{Name} --pg-dump <absolute-executable> --pg-restore <absolute-executable> --output <new-absolute-directory> {Stopped} {EmptyRestore} [{RetainHistory}] [{Prepare} | {CloseWriter} <uuid> {CloseRevision} <uuid>]");
            Console.WriteLine("Source: explicit mixed CistaNas PostgreSQL/S3 configuration and independently pinned owners in environment. Empty restore connection: CISTANAS_V8_RETAINED_PG_CONNECTION. No credentials on command line; capture-only unless explicit initial prepare or both exact active-close IDs are supplied.");
            return 0;
        }
        if (args.Length == 0 || args[0] != Name) return Refuse("InvalidArguments", 2);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is Stopped or EmptyRestore or RetainHistory or Prepare)
            {
                if (!flags.Add(arg)) return Refuse("InvalidArguments", 2);
                continue;
            }
            bool path = Required.Contains(arg, StringComparer.Ordinal);
            if ((!path && arg is not (CloseWriter or CloseRevision)) || ++i >= args.Length
                || path && !Path.IsPathFullyQualified(args[i]) || !values.TryAdd(arg, args[i]))
                return Refuse("InvalidArguments", 2);
        }
        if (Required.Any(x => !values.ContainsKey(x))) return Refuse("InvalidArguments", 2);
        if (!flags.Contains(Stopped) || !flags.Contains(EmptyRestore)) return Refuse("OperatorStopOrIndependentRestoreNotConfirmed", 3);
        bool close = values.ContainsKey(CloseWriter) || values.ContainsKey(CloseRevision);
        bool prepare = flags.Contains(Prepare);
        if (prepare && close) return Refuse("PrepareAndCloseAreMutuallyExclusive", 2);
        Guid writer = Guid.Empty, revision = Guid.Empty;
        if (close && (!values.TryGetValue(CloseWriter, out string? writerText)
            || !values.TryGetValue(CloseRevision, out string? revisionText)
            || !Guid.TryParseExact(writerText, "D", out writer) || writer == Guid.Empty
            || !Guid.TryParseExact(revisionText, "D", out revision) || revision == Guid.Empty))
            return Refuse("ExactActiveCloseIdsRequired", 2);
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += cancelHandler;
        string? stage = null;
        string phase = "configuration";
        try
        {
            var ct = cancel.Token;
            string output = Path.TrimEndingDirectorySeparator(Path.GetFullPath(values["--output"]));
            string parent = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(output)!);
            V8NormalReadAdmission.RejectLink(output);
            if (Directory.Exists(output) || File.Exists(output)) return Refuse("OutputMustNotExist", 2);
            string pgDump = RequireBinary(values["--pg-dump"], "pg_dump");
            string pgRestore = RequireBinary(values["--pg-restore"], "pg_restore");
            var options = new ConfigurationBuilder().AddEnvironmentVariables().Build().GetSection("CistaNas").Get<CistaNasOptions>()
                ?? throw new InvalidDataException("Explicit source configuration required.");
            var mode = options.V8.NormalPostgreSqlWriteServing;
            if (!mode.MixedLegacy.Enabled || !mode.RequireSignedVolumeCreationProofs || options.V8.DeploymentId == Guid.Empty
                || mode.Volumes.Count == 0 || options.Database.CanonicalServerPasswordWrapsEnabled)
                return Refuse("MixedStrictSourceRequired", 2);
            var v8Location = V8MixedStorageConfiguration.ResolveV8(options);
            var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes ?? V8PairVerificationBudget.Default.MaxCiphertextBytes,
                TimeSpan.FromSeconds(mode.VerificationTimeoutSeconds));
            var legacyBudget = V8MixedStorageConfiguration.Budget(mode.MixedLegacy);
            var sourceConnection = Connection(options.Database.ConnectionString);
            var restoreConnection = Connection(Environment.GetEnvironmentVariable("CISTANAS_V8_RETAINED_PG_CONNECTION"));
            phase = "independent-database";
            await using var source = Open(sourceConnection);
            await using (var empty = Open(restoreConnection))
            {
                // Reject aliases to the source before pg_restore is invoked.
                await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(source, empty, ct);
                await RequireEmptyRestoreAsync(empty, ct);
            }
            var storage = options.Storage;
            if ((close || prepare) && (!storage.EnableImmutableCreate || !storage.S3ConditionalRequests.PutIfNoneMatch
                || !storage.S3ConditionalRequests.PutIfMatch
                || (!string.IsNullOrEmpty(storage.EndpointOverride) != mode.CompatibleS3OptIn)))
                return Refuse(prepare ? "ExplicitQualifiedMixedPrepareRequired" : "ExplicitQualifiedMixedCloseRequired", 2);
            await using var v8 = new S3StorageProvider(v8Location.Bucket, storage.RegionOrConnectionString ?? "us-east-1",
                storage.EndpointOverride, v8Location.Prefix, storage.S3ConditionalRequests, storage.EnableImmutableCreate);
            await using var legacy = V8MixedStorageConfiguration.OpenLegacy(options);
            var mixed = new V8MixedLegacyStorageSet(legacy, null, legacyBudget);
            mixed.ValidateLive(v8);
            phase = "source-claim";
            var before = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(source, v8, ct, mixed);
            if (before is { Matches: false } || before is null &&
                (await V8WriterStorageAdmission.ReadAsync(v8, ct) is not null || await V8WriterStorageAdmission.ReadAsync(legacy, ct) is not null))
                return Refuse("UncertainMixedClaim", 3);
            if (prepare && before is not null) return Refuse("InitialPrepareRequiresNoExistingClaim", 3);
            if (close && (before is null || before.Value.State.WriterId != writer || before.Value.State.Revision != revision))
                return Refuse("ExactActiveCloseClaimRequired", 3);
            var pins = mode.Volumes.Select(v => new V8QuiescedLocalPair.VolumeCut(
                new(options.V8.DeploymentId, v.VolumeId, v.Epoch, 0), new(v.OwnerId, v.OwnerFingerprint.ToUpperInvariant()))).ToArray();
            var cuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(source, pins, ct,
                allowSignedExtensions: !prepare, requireSignedVolumeCreationProofs: true);
            // The current verified signed set may have grown while serving.
            // Recover only the unique subset matching the existing durable
            // owner-set digest and all configured independently pinned roots.
            // The existing close implementation still validates every extension.
            var prior = close ? FindExactPriorCuts(cuts, pins, before!.Value.State.VerifiedOwnerSetSha256) : null;
            if (close && prior is null) return Refuse("ExactPriorOwnerSetRequired", 3);
            stage = Path.Combine(parent, ".v8-mixed-dump-" + Guid.NewGuid().ToString("N"));
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(stage);
            else Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string dump = Path.Combine(stage, "input.dump");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(Math.Max(mode.VerificationTimeoutSeconds, mode.MixedLegacy.VerificationTimeoutSeconds)));
            phase = "pg-dump";
            await using (var stream = new FileStream(dump, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await RunPgAsync(pgDump, sourceConnection, ["--format=custom", "--no-owner", "--no-privileges", "--no-password"], null, stream, deadline.Token);
                await stream.FlushAsync(deadline.Token); stream.Flush(flushToDisk: true);
            }
            await using var archive = new FileStream(dump, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            phase = "joint-capture";
            var result = await V8QuiescedPostgreSqlPair.CaptureManyAsync(archive, v8, output,
                async (exact, stop) =>
                {
                    // The explicitly provided empty DB is checked again directly
                    // before the transactional restore; do not use --clean.
                    await using (var check = Open(restoreConnection))
                    {
                        await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(source, check, stop);
                        await RequireEmptyRestoreAsync(check, stop);
                    }
                    phase = "pg-restore";
                    await RunPgAsync(pgRestore, restoreConnection,
                        ["--dbname", restoreConnection.Database!, "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges", "--no-password"], exact, null, stop);
                    phase = "independent-cut-verify";
                    return Open(restoreConnection);
                }, cuts, deadline.Token, budget, new(source, legacy, legacyBudget), includeRetainedDeltaHistory: flags.Contains(RetainHistory));
            phase = "source-claim-recheck";
            var after = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(source, v8, ct, mixed);
            if (before != after || after is { Matches: false } || after is null &&
                (await V8WriterStorageAdmission.ReadAsync(v8, ct) is not null || await V8WriterStorageAdmission.ReadAsync(legacy, ct) is not null))
                return Refuse(prepare ? "SourceClaimChangedRetainPairButDoNotPrepare" : "SourceClaimChangedRetainPairButDoNotClose", 3);
            bool closed = false, prepared = false;
            if (prepare)
            {
                // Retained DB and both object trees were just independently
                // captured. Existing admission primitive rechecks exact cuts,
                // absence of claims, provider conditional semantics and all
                // three durable witnesses before returning. No serving here.
                phase = "prepare-initial-closed";
                await using var retainedDb = Open(restoreConnection);
                var retainedObjects = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(
                    Path.Combine(output, V8QuiescedLocalPair.ObjectsDirectory)));
                var retainedLegacy = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(
                    Path.Combine(output, "legacy-objects")));
                await V8PostgreSqlWriterAdmission.PrepareStoppedAsync(retainedDb, retainedObjects,
                    source, v8, cuts, true, budget, ct, explicitlyQualifyCompatibleS3: mode.CompatibleS3OptIn,
                    requireSignedVolumeCreationProofs: true, mixed: mixed with { Retained = retainedLegacy });
                var witness = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(source, v8, ct, mixed);
                if (witness is not { Matches: true } || witness.Value.State.WriterId is not null
                    || witness.Value.State.VerifiedOwnerSetSha256 != V8PostgreSqlWriterAdmission.OwnerSetDigest(cuts))
                    return Refuse("CapturedPairRetainedPrepareWitnessUncertain", 3);
                prepared = true;
            }
            else if (close)
            {
                phase = "close-exact-active";
                await using var retainedDb = Open(restoreConnection);
                var retainedObjects = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(
                    Path.Combine(output, V8QuiescedLocalPair.ObjectsDirectory)));
                var retainedLegacy = new LocalStorageProvider(V8NormalReadAdmission.RequireDirectory(Path.Combine(output, "legacy-objects")));
                closed = await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(source, v8, retainedDb, retainedObjects,
                    cuts, writer, revision, true, budget, ct, explicitlyQualifyCompatibleS3: mode.CompatibleS3OptIn,
                    priorPinnedCuts: prior, requireSignedVolumeCreationProofs: true, mixed: mixed with { Retained = retainedLegacy });
                if (!closed) return Refuse("CapturedPairRetainedExactCloseRefused", 3);
                var verifiedClosed = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(source, v8, ct, mixed);
                if (verifiedClosed is not { Matches: true } || verifiedClosed.Value.State.WriterId is not null
                    || verifiedClosed.Value.State.VerifiedOwnerSetSha256 != V8PostgreSqlWriterAdmission.OwnerSetDigest(cuts))
                    return Refuse("CapturedPairRetainedCloseWitnessUncertain", 3);
            }
            Console.WriteLine(JsonSerializer.Serialize(new { verified = true, dumpSha256 = result.DumpSha256,
                volumes = result.Verified.Length, legacyObjectCopy = true, activeWriterClosed = closed, initialWriterPrepared = prepared,
                cuts = cuts.Select(c => new { deploymentId = c.Expected.DeploymentId.ToString("D"),
                    volumeId = c.Expected.VolumeId.ToString("D"), keyEpoch = c.Expected.KeyEpoch,
                    catalogRevision = c.Expected.CatalogRevision, ownerId = c.IndependentlyPinnedOwner.UserId,
                    ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint }) }));
            return 0;
        }
        catch (OperationCanceledException) { return Refuse("Cancelled", 3); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException
            or ArgumentException or NpgsqlException or System.ComponentModel.Win32Exception or TimeoutException
            or Amazon.Runtime.AmazonServiceException or Amazon.Runtime.AmazonClientException)
        { return Refuse("MixedStoppedPairUnavailableOrUncertain:" + phase + ":" + error.GetType().Name, 3); }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
            if (stage is not null && Directory.Exists(stage))
            {
                try { Directory.Delete(stage, recursive: true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    // No unbounded subset search: the strict verifier already caps the
    // actual set at MaxPairedVolumes. A missing or nonunique digest fails closed.
    internal static V8QuiescedLocalPair.VolumeCut[]? FindExactPriorCuts(
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> current, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> roots,
        string digest)
    {
        if (current.Count is < 1 or > V8QuiescedLocalPair.MaxPairedVolumes || roots.Count is < 1
            || roots.Count > current.Count || digest.Length != 64) return null;
        V8QuiescedLocalPair.VolumeCut[]? result = null;
        for (int mask = 1; mask < (1 << current.Count); mask++)
        {
            var selected = current.Where((_, index) => (mask & (1 << index)) != 0).ToArray();
            if (selected.Length < roots.Count || roots.Any(root => !selected.Any(c =>
                c.Expected.DeploymentId == root.Expected.DeploymentId && c.Expected.VolumeId == root.Expected.VolumeId
                && c.Expected.KeyEpoch == root.Expected.KeyEpoch && c.IndependentlyPinnedOwner == root.IndependentlyPinnedOwner)))
                continue;
            if (!string.Equals(V8PostgreSqlWriterAdmission.OwnerSetDigest(selected), digest, StringComparison.Ordinal)) continue;
            if (result is not null) return null;
            result = selected;
        }
        return result;
    }

    private static string RequireBinary(string path, string name)
    {
        path = Path.GetFullPath(path);
        _ = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(path)!);
        V8NormalReadAdmission.RejectLink(path);
        if (!File.Exists(path) || !string.Equals(Path.GetFileName(path), name + (OperatingSystem.IsWindows() ? ".exe" : ""),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new InvalidDataException("Explicit official PostgreSQL executable required.");
        return path;
    }

    private static NpgsqlConnectionStringBuilder Connection(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) throw new InvalidDataException("Explicit PostgreSQL connection required.");
        var c = new NpgsqlConnectionStringBuilder(raw) { Pooling = false };
        // Use one explicit host/database/user. No service files, fallback hosts,
        // Unix sockets or implicit libpq destination selection.
        if (string.IsNullOrWhiteSpace(c.Host) || Uri.CheckHostName(c.Host) == UriHostNameType.Unknown
            || string.IsNullOrWhiteSpace(c.Database) || string.IsNullOrWhiteSpace(c.Username)
            || c.Database.StartsWith("-", StringComparison.Ordinal) || c.Username.StartsWith("-", StringComparison.Ordinal)
            || c.Database.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch is not ('_' or '-' or '.'))
            || c.Username.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch is not ('_' or '-' or '.')))
            throw new InvalidDataException("Explicit unambiguous PostgreSQL endpoint required.");
        return c;
    }

    private static AppDbContext Open(NpgsqlConnectionStringBuilder connection) => new(
        new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(connection.ConnectionString,
            m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);

    private static async Task RequireEmptyRestoreAsync(AppDbContext db, CancellationToken ct)
    {
        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var command = db.Database.GetDbConnection().CreateCommand();
            command.CommandText = """
                SELECT
                  EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'
                      AND n.nspname NOT LIKE 'pg_temp%')
                  OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname NOT IN ('pg_catalog','information_schema','public')
                    AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%')
                  OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON p.pronamespace=n.oid
                    WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
                  OR EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON t.typnamespace=n.oid
                    WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
                  OR EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql')
                """;
            if (await command.ExecuteScalarAsync(ct) is not false)
                throw new InvalidDataException("The independently selected restore database is not empty.");
        }
        finally { await db.Database.CloseConnectionAsync(); }
    }

    private static async Task RunPgAsync(string binary, NpgsqlConnectionStringBuilder c, string[] args,
        Stream? input, Stream? output, CancellationToken ct)
    {
        var start = new ProcessStartInfo(binary) { UseShellExecute = false, RedirectStandardInput = input is not null,
            RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string key in start.Environment.Keys.Where(k => k.StartsWith("PG", StringComparison.OrdinalIgnoreCase)).ToArray())
            start.Environment.Remove(key);
        start.Environment["PGHOST"] = c.Host;
        start.Environment["PGPORT"] = c.Port.ToString(CultureInfo.InvariantCulture);
        start.Environment["PGDATABASE"] = c.Database;
        start.Environment["PGUSER"] = c.Username;
        start.Environment["PGPASSWORD"] = c.Password ?? "";
        start.Environment["PGCONNECT_TIMEOUT"] = "5";
        start.Environment["PGSSLMODE"] = c.SslMode switch
        {
            SslMode.Disable => "disable", SslMode.Allow => "allow", SslMode.Prefer => "prefer",
            SslMode.Require => "require", SslMode.VerifyCA => "verify-ca", SslMode.VerifyFull => "verify-full",
            _ => throw new InvalidDataException("Unsupported PostgreSQL TLS mode.")
        };
        if (!string.IsNullOrEmpty(c.RootCertificate)) start.Environment["PGSSLROOTCERT"] = c.RootCertificate;
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Cannot start explicit PostgreSQL tool.");
        try
        {
            Task stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
            Task stdout = output is null ? process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, ct)
                : CopyBoundedDumpAsync(process.StandardOutput.BaseStream, output, ct);
            Task send = input is null ? Task.CompletedTask : SendAsync();
            // A bounded stdout failure must stop the process immediately, not
            // wait forever for a blocked child filling its pipe.
            var done = await Task.WhenAny(stdout, process.WaitForExitAsync(ct));
            if (done == stdout) await stdout;
            await Task.WhenAll(stdout, stderr, send, process.WaitForExitAsync(ct));
            if (process.ExitCode != 0) throw new IOException("PostgreSQL tool refused the stopped cut.");
            async Task SendAsync()
            {
                await using var pipe = process.StandardInput.BaseStream;
                await input!.CopyToAsync(pipe, ct);
            }
        }
        finally
        {
            if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
        }
    }

    private static async Task CopyBoundedDumpAsync(Stream input, Stream output, CancellationToken ct)
    {
        byte[] buffer = new byte[65536]; long total = 0;
        for (int n; (n = await input.ReadAsync(buffer, ct)) != 0;)
        {
            total = checked(total + n);
            if (total > MaxDumpBytes) throw new InvalidDataException("The stopped PostgreSQL dump exceeds the supported bound.");
            await output.WriteAsync(buffer.AsMemory(0, n), ct);
        }
    }

    private static int Refuse(string reason, int status) { Console.Error.WriteLine(reason); return status; }
}
