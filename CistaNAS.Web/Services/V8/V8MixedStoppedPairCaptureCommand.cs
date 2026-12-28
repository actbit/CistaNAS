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
/// Does not stop the host, claim admission, close an active writer, delete data,
/// select a restore database automatically, or activate either database.</summary>
internal static class V8MixedStoppedPairCaptureCommand
{
    internal const string Name = "--v8-capture-stopped-mixed-postgresql-pair";
    private const string Stopped = "--confirm-all-writers-stopped-and-drained";
    private const string EmptyRestore = "--confirm-empty-independent-restore";
    private const long MaxDumpBytes = 256L * 1024 * 1024;
    private static readonly string[] Required = ["--pg-dump", "--pg-restore", "--output"];

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is [Name, "--help"])
        {
            Console.WriteLine($"{Name} --pg-dump <absolute-executable> --pg-restore <absolute-executable> --output <new-absolute-directory> {Stopped} {EmptyRestore}");
            Console.WriteLine("Source: explicit mixed CistaNas PostgreSQL/S3 configuration and independently pinned owners in environment. Empty restore connection: CISTANAS_V8_RETAINED_PG_CONNECTION. No credentials on command line; no writer claim changes.");
            return 0;
        }
        if (args.Length == 0 || args[0] != Name) return Refuse("InvalidArguments", 2);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is Stopped or EmptyRestore)
            {
                if (!flags.Add(arg)) return Refuse("InvalidArguments", 2);
                continue;
            }
            if (!Required.Contains(arg, StringComparer.Ordinal) || ++i >= args.Length ||
                !Path.IsPathFullyQualified(args[i]) || !values.TryAdd(arg, args[i]))
                return Refuse("InvalidArguments", 2);
        }
        if (Required.Any(x => !values.ContainsKey(x))) return Refuse("InvalidArguments", 2);
        if (!flags.Contains(Stopped) || !flags.Contains(EmptyRestore)) return Refuse("OperatorStopOrIndependentRestoreNotConfirmed", 3);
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
            var pins = mode.Volumes.Select(v => new V8QuiescedLocalPair.VolumeCut(
                new(options.V8.DeploymentId, v.VolumeId, v.Epoch, 0), new(v.OwnerId, v.OwnerFingerprint.ToUpperInvariant()))).ToArray();
            var cuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(source, pins, ct,
                allowSignedExtensions: true, requireSignedVolumeCreationProofs: true);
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
                }, cuts, deadline.Token, budget, new(source, legacy, legacyBudget));
            phase = "source-claim-recheck";
            var after = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(source, v8, ct, mixed);
            if (before != after || after is { Matches: false } || after is null &&
                (await V8WriterStorageAdmission.ReadAsync(v8, ct) is not null || await V8WriterStorageAdmission.ReadAsync(legacy, ct) is not null))
                return Refuse("SourceClaimChangedRetainPairButDoNotClose", 3);
            Console.WriteLine(JsonSerializer.Serialize(new { verified = true, dumpSha256 = result.DumpSha256,
                volumes = result.Verified.Length, legacyObjectCopy = true, activeWriterClosed = false,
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
