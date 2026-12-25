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
        string prefix = "canonical-fixture-" + suffix;
        db.Pooling = false;
        var admin = new NpgsqlConnectionStringBuilder(db.ConnectionString) { Database = "postgres" };
        var liveConnection = new NpgsqlConnectionStringBuilder(db.ConnectionString) { Database = live };
         await using var control = new NpgsqlConnection(admin.ConnectionString);
        await control.OpenAsync();

        bool liveCreated = false;
        try
        {
            await using (var create = new NpgsqlCommand($"CREATE DATABASE {live}", control))
                await create.ExecuteNonQueryAsync();
            liveCreated = true;
 
            await ServerVolumeCanonicalMountQualificationTests.VerifyAsync(
                (root, qualified) => TestHelper.BuildTestServices(
                    storageOpts: new StorageOptions { Provider = "s3" }, storageFactory: _ => OpenSource(),
                    existingDataRoot: root, canonicalWrapReadQualification: qualified,
                    postgresConnection: liveConnection.ConnectionString), CaptureRestoreAsync, "PG_SEAWEED");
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

        async Task<(IServiceProvider sp, string dataRoot)> CaptureRestoreAsync(string root)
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
                return TestHelper.BuildTestServices(existingDataRoot: copyRoot, canonicalWrapReadQualification: true,
                    postgresConnection: restoredConnection.ConnectionString);
            }
            catch { Directory.Delete(copyRoot, true); throw; }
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
