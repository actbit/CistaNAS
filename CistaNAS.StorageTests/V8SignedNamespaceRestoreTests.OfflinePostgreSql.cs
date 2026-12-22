using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed partial class V8SignedNamespaceRestoreTests
{
    private delegate Task PgFixtureCommand(Stream? input, Stream? output, params string[] command);
    private static async Task<LocalStorageProvider> CaptureAndRestorePostgreSqlPairAsync(
        DirectoryInfo root, LocalStorageProvider srcObjects, string phase, V8ExpectedSnapshot expected,
        V8SlotSignerPin pin, Func<string, AppDbContext> open, PgFixtureCommand container,
        List<(string Dump, byte[] Sha256)> pgPublished)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Disposable Linux fixture only.");
        // The fixture owns all writers; no server, external process or maintenance job
        // can write. Pooling is disabled. Connection check validates this assumption
        // here, but is not a production lease or cross-process exclusion mechanism.
        var control = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG"));
        Assert.Equal("127.0.0.1", control.Host);
        Assert.Equal("backup_src", control.Database);
        Assert.Equal("fixture", control.Username);
        control.Database = "postgres";
        control.Pooling = false;
        await using (var db = new NpgsqlConnection(control.ConnectionString))
        {
            await db.OpenAsync();
            await using var cmd = db.CreateCommand();
            cmd.CommandText = "SELECT count(*) FROM pg_stat_activity WHERE datname = 'backup_src' AND backend_type = 'client backend'";
            Assert.Equal(0L, (long)(await cmd.ExecuteScalarAsync())!);
        }

        long revision = expected.CatalogRevision;
        var pair = Path.Combine(root.FullName, "pg-pair-" + phase);
        string spool = Path.Combine(root.FullName, "pg-input-" + phase + ".dump");
        using var copyBudget = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using (var output = File.Create(spool))
            await container(null, output, "pg_dump", "-U", "fixture", "-Fc",
                "--no-owner", "--no-privileges", "-d", "backup_src");

        if (phase == "one")
        {
            string rejected = Path.Combine(root.FullName, "pg-wrong-revision");
            await using var input = File.OpenRead(spool);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedPostgreSqlPair.CaptureAsync(
                input, srcObjects, rejected, (dump, ct) => CreateDisposableAsync(dump, "quarantine", ct),
                expected with { CatalogRevision = revision + 1 }, pin, copyBudget.Token));
            Assert.False(Directory.Exists(rejected));
            Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pg-pair-tmp-*"));
        }
        V8PostgreSqlPairCapture capture;
        await using (var input = File.OpenRead(spool))
            capture = await V8QuiescedPostgreSqlPair.CaptureAsync(input, srcObjects, pair,
                (dump, ct) => CreateDisposableAsync(dump, "verify_" + phase, ct),
                expected, pin, copyBudget.Token);
        File.Delete(spool);
        string publishedDump = Path.Combine(pair, V8QuiescedPostgreSqlPair.DumpFile);
        byte[] digest = Convert.FromHexString(capture.DumpSha256);
        pgPublished.Add((publishedDump, digest));
        foreach (var prior in pgPublished) Assert.Equal(prior.Sha256, await DigestAsync(prior.Dump));
        await using (var input = File.OpenRead(publishedDump))
            await RestoreAsync(input, DbName(phase)); // second independent, empty database
        var publishedObjects = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory));
        var restoredObjects = new LocalStorageProvider(Path.Combine(root.FullName, "verified-pg-restore-" + phase),
            enableImmutableCreate: true);
        Assert.Empty(await restoredObjects.ListAsync(null, copyBudget.Token));
        await using (var recovered = open(phase))
        {
            Assert.Equal(capture.Verified, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                recovered, publishedObjects, restoredObjects, expected, pin, copyBudget.Token));
            Assert.Equal(capture.Verified, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                recovered, restoredObjects, expected, pin, copyBudget.Token));
        }
        Console.WriteLine($"PG17_REUSABLE_OFFLINE_PAIR provider=local phase={phase} revision={revision} objects={capture.Verified.Objects} tombstones={capture.Verified.TerminalUnlinks}");
        return restoredObjects;

        async Task<AppDbContext> CreateDisposableAsync(Stream dump, string phaseName, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            await RestoreAsync(dump, DbName(phaseName));
            ct.ThrowIfCancellationRequested();
            return open(phaseName);
        }
        async Task<byte[]> DigestAsync(string file)
        {
            await using var input = File.OpenRead(file);
            return await SHA256.HashDataAsync(input);
        }
        string DbName(string phaseName) => "backup_" + phaseName;
        async Task RestoreAsync(Stream input, string database)
        {
            await container(null, null, "createdb", "-U", "fixture", database);
            await container(input, null, "pg_restore", "-U", "fixture", "-d", database,
                "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");
        }
    }
}
