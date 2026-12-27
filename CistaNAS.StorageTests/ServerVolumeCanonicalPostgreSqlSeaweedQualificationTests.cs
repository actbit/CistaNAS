using System.Diagnostics;
using System.Security.Cryptography;
using Amazon.S3;
using CistaNAS.Tests;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Storage;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumeCanonicalPostgreSqlSeaweedQualificationTests
{
    [Fact]
    public async Task RealPostgreSqlSeaweedPairReopensWithPublishedPassword()
    {
        string? pg = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG");
        string? endpoint = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED");
        if (pg is null || endpoint is null) return; // required explicitly by disposable CI
        var db = new NpgsqlConnectionStringBuilder(pg);
        Assert.Equal("127.0.0.1", db.Host);
        Assert.Equal("fixture", db.Username);
        Assert.Equal("backup_src", db.Database);
        var uri = new Uri(endpoint);
        Assert.Equal("127.0.0.1", uri.Host);
        Assert.Equal("http", uri.Scheme);
        string access = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")
            ?? throw new InvalidOperationException("Missing isolated storage access.");
        string secret = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")
            ?? throw new InvalidOperationException("Missing isolated storage secret.");
        string container = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER")
            ?? throw new InvalidOperationException("Missing isolated PostgreSQL container.");
        Assert.Matches("^[0-9a-f]{12,64}$", container);
        string suffix = Guid.NewGuid().ToString("N");
        string live = "canonical_live_" + suffix;
        var restoredDatabases = new List<string>();
        var restoredConnections = new Dictionary<string, string>(StringComparer.Ordinal);
        string prefix = "canonical-fixture-" + suffix;
        db.Pooling = false;
        var admin = new NpgsqlConnectionStringBuilder(db.ConnectionString) { Database = "postgres" };
        var liveConnection = new NpgsqlConnectionStringBuilder(db.ConnectionString) { Database = live };
         await using var control = new NpgsqlConnection(admin.ConnectionString);
        await control.OpenAsync();

        bool liveCreated = false;
        int captures = 0;
        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")
            ?? throw new InvalidOperationException("Stock Program binary is required for disposable canonical pair verification.");
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        try
        {
            await using (var create = new NpgsqlCommand($"CREATE DATABASE {live}", control))
                await create.ExecuteNonQueryAsync();
            liveCreated = true;
 
            await ServerVolumeCanonicalMountQualificationTests.VerifyAsync(
                (root, qualified) => TestHelper.BuildTestServices(
                    storageOpts: new StorageOptions { Provider = "s3" }, storageFactory: _ => OpenSource(),
                    existingDataRoot: root, canonicalWrapReadQualification: qualified,
                    postgresConnection: liveConnection.ConnectionString), root => CaptureRestoreAsync(root, verifyStock: true), "PG_SEAWEED",
                (restoredRoot, username, password, volume, original) => CanonicalStockRuntimeFixture.ExerciseAsync(
                    program, restoredRoot, username, password, volume, original, postgresConnection: restoredConnections[restoredRoot],
                    filename: "fixture-0.bin", guest: "canonical-guest", guestPassword: "fixture-guest-new9!",
                    additionalFiles: AdditionalOriginalFiles()));

            // Independent generated prefix, never the verified volume pair.
            // The compatible endpoint fixture may exercise conditional
            // semantics; ordinary provider configuration remains disabled.
            await using var ordinary = OpenAdmission(qualified: false);
            await Assert.ThrowsAsync<NotSupportedException>(() => CanonicalStorageAdmission.CompareExchangeAsync(
                ordinary, null, Guid.NewGuid().ToByteArray(), default));
            await using var first = OpenAdmission(qualified: true);
            await using var second = OpenAdmission(qualified: true);
            await CanonicalStorageAdmissionTests.ExerciseAsync(first, second);
            Console.WriteLine("CANONICAL_WRAP_PG_SEAWEED_STORAGE_ADMISSION SINGLE_CREATE SINGLE_EXCHANGE STALE_REFUSED PERSISTED ORDINARY_DISABLED");
            // Real compatible S3 marker CAS is a separate qualification even
            // on the generated immutable fixture. Never inherit canonical
            // admission permission or flip ordinary immutable capability.
            byte[] canonicalMarker = Assert.IsType<byte[]>(await ordinary.ReadAsync(CanonicalStorageAdmission.Key));
            Assert.False(V8WriterStorageAdmission.IsSupported(first));
            Assert.False(V8WriterStorageAdmission.IsSupported(ordinary));
            await Assert.ThrowsAsync<NotSupportedException>(() => V8WriterStorageAdmission.QualifyAsync(ordinary, default));
            await Assert.ThrowsAsync<NotSupportedException>(() => V8WriterStorageAdmission.CompareExchangeAsync(
                first, null, Guid.NewGuid().ToByteArray(), default));
            await V8WriterStorageAdmission.QualifyAsync(first, default);
            Assert.False(V8WriterStorageAdmission.IsSupported(second));
            await V8WriterStorageAdmission.QualifyAsync(second, default);
            byte[] latest = await V8WriterStorageAdmissionTests.ExerciseAsync(first, second);
            await using var reopenedV8 = OpenAdmission(qualified: true);
            Assert.False(V8WriterStorageAdmission.IsSupported(reopenedV8));
            Assert.Equal(latest, await V8WriterStorageAdmission.ReadAsync(reopenedV8, default));
            await V8WriterStorageAdmission.QualifyAsync(reopenedV8, default);
            Assert.Equal(latest, await V8WriterStorageAdmission.ReadAsync(reopenedV8, default));
            Assert.Equal(latest, await V8WriterStorageAdmission.ReadAsync(ordinary, default));
            Assert.Equal(canonicalMarker, await ordinary.ReadAsync(CanonicalStorageAdmission.Key));
            Assert.False(ordinary.SupportsImmutableCreate);
            Assert.False(V8WriterStorageAdmission.IsSupported(ordinary));
            Console.WriteLine("V8_PG_SEAWEED_STORAGE_ADMISSION SEPARATE_PROBE SINGLE_CREATE SINGLE_EXCHANGE STALE_REFUSED PERSISTED ORDINARY_DISABLED");


            // The original generated live S3 source remained unbound
            // throughout the independent PG/local serving rehearsal above.
            // Take a fresh stopped retained pair and now qualify the actual
            // stock S3 ordinary path with its separate, per-process probe.
            string runtimeRoot = Directory.CreateTempSubdirectory("canonical-stock-seaweed-").FullName;
            string? retainedRoot = null;
            try
            {
                var retainedPair = await CaptureRestoreAsync(runtimeRoot, verifyStock: false);
                retainedRoot = retainedPair.dataRoot;
                await ((ServiceProvider)retainedPair.sp).DisposeAsync();
                var priorHashes = new Dictionary<string, byte[]>();
                foreach (string path in Directory.EnumerateFiles(retainedRoot, "*", SearchOption.AllDirectories))
                {
                    using var input = File.OpenRead(path);
                    priorHashes.Add(Path.GetRelativePath(retainedRoot, path), await SHA256.HashDataAsync(input));
                }
                await using var liveStorage = OpenSource();
                Assert.False(liveStorage.SupportsImmutableCreate);
                Assert.False(CanonicalStorageAdmission.IsSupported(liveStorage));
                var prepared = await StockVerifyAsync("prepare-serving", retainedRoot, runtimeRoot,
                    restoredConnections[retainedRoot], compatibleOptIn: true);
                Assert.Equal(0, prepared.ExitCode);
                Assert.Contains("CANONICAL_WRAP_OPERATOR_PREPARED_SERVING", prepared.Text);
                byte[] content = new byte[5 * 1024 * 1024 + 37];
                new Random(100).NextBytes(content);
                await CanonicalStockRuntimeFixture.ExerciseAsync(program, runtimeRoot, "canonical-fixture",
                    "fixture-new9!", "wrap-a", content, postgresConnection: liveConnection.ConnectionString,
                    filename: "fixture-0.bin", guest: "canonical-guest", guestPassword: "fixture-guest-new9!",
                    configureStorage: ConfigureCompatibleStorage, runtimeStorage: liveStorage,
                    runtimeMarker: "CANONICAL_WRAP_ACTUAL_STOCK_RUNTIME_PG_SEAWEED", additionalFiles: AdditionalOriginalFiles());
                Assert.False(liveStorage.SupportsImmutableCreate);
                Assert.False(CanonicalStorageAdmission.IsSupported(liveStorage));
                byte[] probe = Assert.IsType<byte[]>(await liveStorage.ReadAsync(".canonical-server-admission.probe"));
                Assert.Equal(20, probe.Length);
                Assert.Equal(priorHashes.Keys.Order(StringComparer.Ordinal),
                    Directory.EnumerateFiles(retainedRoot, "*", SearchOption.AllDirectories)
                        .Select(p => Path.GetRelativePath(retainedRoot, p)).Order(StringComparer.Ordinal));
                foreach (var (relative, hash) in priorHashes)
                {
                    using var input = File.OpenRead(Path.Combine(retainedRoot, relative));
                    Assert.Equal(hash, await SHA256.HashDataAsync(input));
                }
                Console.WriteLine("CANONICAL_WRAP_ACTUAL_PG_SEAWEED_COMPATIBLE_PROBE PERSISTED NO_V8_IMMUTABLE_ENABLE RETAINED_SOURCE_SHA");
            }
            finally
            {
                if (retainedRoot is not null) Directory.Delete(retainedRoot, true);
                Directory.Delete(runtimeRoot, true);
            }
        }
        finally
        {
            foreach (string restored in restoredDatabases)
            {
                await using var drop = new NpgsqlCommand($"DROP DATABASE {restored}", control);
                await drop.ExecuteNonQueryAsync();
            }
            if (liveCreated)
            {
                await using var drop = new NpgsqlCommand($"DROP DATABASE {live}", control);
                await drop.ExecuteNonQueryAsync();
            }
            // The generated source prefix remains until the disposable CI container exits.
        }

        S3StorageProvider OpenSource() => new("paired-multi-fixture", "us-east-1", endpoint, prefix,
            new AmazonS3Client(access, secret, new AmazonS3Config
            {
                ServiceURL = endpoint, ForcePathStyle = true, AuthenticationRegion = "us-east-1"
            }));

        S3StorageProvider OpenAdmission(bool qualified) => new("paired-multi-fixture", "us-east-1", endpoint,
            prefix + "-admission", new AmazonS3Client(access, secret, new AmazonS3Config
            {
                ServiceURL = endpoint, ForcePathStyle = true, AuthenticationRegion = "us-east-1"
            }), new S3ConditionalRequestOptions(), enableImmutableCreate: qualified, isolatedImmutableFixture: qualified);

        async Task<(IServiceProvider sp, string dataRoot)> CaptureRestoreAsync(string root, bool verifyStock)
        {
            // The common fixture has disposed every writer, mount and DB scope.
            // Prove there is no live database client before taking the paired cut.
            await using (var count = new NpgsqlCommand(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = @db AND backend_type = 'client backend'", control))
            {
                count.Parameters.AddWithValue("db", live);
                Assert.Equal(0L, (long)(await count.ExecuteScalarAsync())!);
            }
            string restored = "canonical_restore_" + Guid.NewGuid().ToString("N");
            var restoredConnection = new NpgsqlConnectionStringBuilder(db.ConnectionString) { Database = restored };
            await using (var create = new NpgsqlCommand($"CREATE DATABASE {restored}", control))
                await create.ExecuteNonQueryAsync();
            restoredDatabases.Add(restored);
            string copyRoot = Directory.CreateTempSubdirectory("canonical-pg-seaweed-restore-").FullName;
            string dump = Path.Combine(root, restored + ".dump");
            try
            {
                await using (var output = File.Create(dump))
                    await DockerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc",
                        "--no-owner", "--no-privileges", "-d", live);
                await using (var original = File.OpenRead(dump))
                {
                    Assert.True(original.Length > 0);
                    byte[] hash = await SHA256.HashDataAsync(original);
                    original.Position = 0;
                    await DockerAsync(original, Stream.Null, "pg_restore", "-U", "fixture",
                        "--exit-on-error", "--no-owner", "--no-privileges", "-d", restored);
                    original.Position = 0;
                    Assert.Equal(hash, await SHA256.HashDataAsync(original));
                }
                await using var source = OpenSource();
                var target = new LocalStorageProvider(copyRoot);
                var objects = await source.ListAsync();
                Assert.InRange(objects.Count, 1, 1024);
                long copiedBytes = 0;
                foreach (string key in objects)
                {
                    byte[] body = Assert.IsType<byte[]>(await source.ReadAsync(key));
                    copiedBytes += body.LongLength;
                    Assert.InRange(copiedBytes, 1, 64L * 1024 * 1024);
                    using var input = new MemoryStream(body, writable: false);
                    await target.WriteAtomicAsync(key, input);
                    Assert.Equal(SHA256.HashData(body), SHA256.HashData(Assert.IsType<byte[]>(await target.ReadAsync(key))));
                }
                Assert.Equal(objects.OrderBy(x => x, StringComparer.Ordinal),
                    (await target.ListAsync(null)).OrderBy(x => x, StringComparer.Ordinal));
                Console.WriteLine($"CANONICAL_WRAP_PG_SEAWEED_PAIRED_COPY OBJECTS={objects.Count} BYTES={copiedBytes}");
                // The live source and independently restored pair are stopped,
                // with distinct DB names and disjoint object roots. Exercise
                // the actual stock operator using its PostgreSQL read-only
                // source session, not just the in-process verifier.
                if (verifyStock) captures++;
                if (verifyStock) Assert.InRange(captures, 1, 2);
                if (verifyStock && captures == 1)
                {
                    var verify = await StockVerifyAsync("verify", copyRoot, root, restoredConnection.ConnectionString);
                    Assert.Equal(0, verify.ExitCode);
                    Assert.Contains("CANONICAL_WRAP_OPERATOR_VERIFIED VOLUMES=2", verify.Text);
                    var refused = await StockVerifyAsync("verify-canonical", copyRoot, root, restoredConnection.ConnectionString);
                    Assert.NotEqual(0, refused.ExitCode);
                    Assert.Contains("legacy server password volume remains", refused.Text);
                }
                else if (verifyStock)
                {
                    var ready = await StockVerifyAsync("verify-canonical", copyRoot, root, restoredConnection.ConnectionString);
                    Assert.Equal(0, ready.ExitCode);
                    Assert.Contains("CANONICAL_WRAP_OPERATOR_CANONICAL_PAIR_READY VOLUMES=2", ready.Text);
                    Console.WriteLine("CANONICAL_WRAP_ACTUAL_PROGRAM_PG_SEAWEED LEGACY_VERIFY LEGACY_READY_REFUSED CANONICAL_PAIR_READY");
                }
                restoredConnections.Add(copyRoot, restoredConnection.ConnectionString);
                return TestHelper.BuildTestServices(existingDataRoot: copyRoot, canonicalWrapReadQualification: true,
                    postgresConnection: restoredConnection.ConnectionString);
            }
            catch { Directory.Delete(copyRoot, true); throw; }
        }

        async Task<(int ExitCode, string Text)> StockVerifyAsync(string command, string priorRoot,
            string candidateRoot, string retainedConnection, bool compatibleOptIn = false)
        {
            var start = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.ArgumentList.Add(program);
            start.ArgumentList.Add("--canonical-wrap-candidate-command=" + command);
            start.ArgumentList.Add("--canonical-wrap-confirm-stopped-retained=true");
            start.ArgumentList.Add("--canonical-wrap-prior-provider=postgresql");
            start.ArgumentList.Add("--canonical-wrap-prior-storage-root=" + priorRoot);
            // Keep generated fixture credentials out of command arguments.
            start.Environment["canonical-wrap-prior-connection"] = retainedConnection;
            start.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
            start.Environment["CistaNas__Network__SchemeMode"] = "http";
            start.Environment["CistaNas__DataRoot"] = candidateRoot;
            start.Environment["CistaNas__Database__Provider"] = "postgresql";
            start.Environment["CistaNas__Database__ConnectionString"] = liveConnection.ConnectionString;
            start.Environment["CistaNas__Storage__Provider"] = "s3";
            start.Environment["CistaNas__Storage__BucketOrContainer"] = "paired-multi-fixture";
            start.Environment["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
            start.Environment["CistaNas__Storage__EndpointOverride"] = endpoint;
            start.Environment["CistaNas__Storage__PathPrefix"] = prefix;
            start.Environment["CistaNas__Backup__Enabled"] = "false";
            start.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
            start.Environment["AWS_ACCESS_KEY_ID"] = access;
            start.Environment["AWS_SECRET_ACCESS_KEY"] = secret;
            start.Environment["AWS_REGION"] = "us-east-1";
            if (compatibleOptIn) ConfigureCompatibleStorage(start);
            using var child = Process.Start(start) ?? throw new IOException("Could not start stock canonical verification.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var stdout = child.StandardOutput.ReadToEndAsync(deadline.Token);
            var stderr = child.StandardError.ReadToEndAsync(deadline.Token);
            try
            {
                await child.WaitForExitAsync(deadline.Token);
                return (child.ExitCode, (await stdout) + (await stderr));
            }
            finally { if (!child.HasExited) child.Kill(entireProcessTree: true); }
        }

        static (string Volume, string Filename, byte[] Content)[] AdditionalOriginalFiles()
        {
            static byte[] Bytes(int size, int seed) { byte[] data = new byte[size]; new Random(seed).NextBytes(data); return data; }
            return [("wrap-a", "fixture-1.bin", Bytes(4133, 200)),
                ("wrap-b", "fixture-0.bin", Bytes(5 * 1024 * 1024 + 37, 101)),
                ("wrap-b", "fixture-1.bin", Bytes(4133, 201))];
        }

        void ConfigureCompatibleStorage(ProcessStartInfo start)
        {
            start.Environment["CistaNas__Storage__Provider"] = "s3";
            start.Environment["CistaNas__Storage__BucketOrContainer"] = "paired-multi-fixture";
            start.Environment["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
            start.Environment["CistaNas__Storage__EndpointOverride"] = endpoint;
            start.Environment["CistaNas__Storage__PathPrefix"] = prefix;
            start.Environment["CistaNas__Storage__CanonicalAdmissionCompatibleEndpointOptIn"] = "true";
            start.Environment["CistaNas__Volume__ChunkStorage"] = "auto";
            start.Environment["AWS_ACCESS_KEY_ID"] = access;
            start.Environment["AWS_SECRET_ACCESS_KEY"] = secret;
            start.Environment["AWS_REGION"] = "us-east-1";
        }

        async Task DockerAsync(Stream? input, Stream output, params string[] args)
        {
            var start = new ProcessStartInfo("docker")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                RedirectStandardInput = input is not null
            };
            start.ArgumentList.Add("exec");
            if (input is not null) start.ArgumentList.Add("-i");
            start.ArgumentList.Add(container);
            foreach (string arg in args) start.ArgumentList.Add(arg);
            using var process = Process.Start(start) ?? throw new IOException("Could not start disposable DB tool.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var error = process.StandardError.ReadToEndAsync(deadline.Token);
            var drain = process.StandardOutput.BaseStream.CopyToAsync(output, deadline.Token);
            try
            {
                if (input is not null)
                {
                    await input.CopyToAsync(process.StandardInput.BaseStream, deadline.Token);
                    process.StandardInput.Close();
                }
                await Task.WhenAll(drain, process.WaitForExitAsync(deadline.Token), error);
                Assert.Equal(0, process.ExitCode);
            }
            catch
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                throw;
            }
        }
    }
}
