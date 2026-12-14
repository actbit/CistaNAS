using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public sealed class CloudDatabaseSnapshotTests
{
    [Theory]
    [InlineData(false, true, "db/test.sqlite")]
    [InlineData(true, true, "db/test.sqlite")]
    [InlineData(true, false, "db/test.sqlite")]
    [InlineData(false, true, null)]
    public async Task CloudDatabaseInclusionMatchesConfiguredPolicyAndActualArchive(bool includeDatabase, bool hasBlob, string? configuredKey)
    {
        var root = Directory.CreateTempSubdirectory("cistanas-cloud-backup-policy-");
        try
        {
            string cloudRoot = Path.Combine(root.FullName, "fake-cloud");
            string backupRoot = Path.Combine(root.FullName, "backup");
            var opts = new CistaNasOptions
            {
                DataRoot = Path.Combine(root.FullName, "data"),
                Storage = new StorageOptions { Provider = "s3", VolumeDataPath = Path.Combine(root.FullName, "isolated-db") },
                Database = new DatabaseOptions { Provider = "s3", BlobKey = configuredKey },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backupRoot, IncludeDatabase = includeDatabase, VerifyAfterWrite = true }
            };
            string key = configuredKey ?? "cista.db";
            var storage = new LocalStorageProvider(cloudRoot);
            await storage.WriteAtomicAsync("objects/fixture.bin", new MemoryStream([1, 2, 3]));
            if (hasBlob) await storage.WriteAtomicAsync(key, new MemoryStream("synthetic existing database bytes"u8.ToArray()));
            using var cloudSync = new CloudSqliteSync(storage, opts.Storage, opts.Database);
            using var provider = new ServiceCollection().AddSingleton(cloudSync).BuildServiceProvider();
            var service = new AutoBackupService(storage, Options.Create(opts), provider, NullLogger<AutoBackupService>.Instance);
            var status = await service.RunOnceAsync();
            Assert.NotNull(status.LastSuccessfulBackupAt);
            string snapshot = Assert.Single(Directory.GetDirectories(backupRoot));
            Assert.True(File.Exists(Path.Combine(snapshot, "objects", "objects", "fixture.bin")));
            bool shouldInclude = includeDatabase && hasBlob;
            Assert.Equal(shouldInclude, File.Exists(Path.Combine(snapshot, "objects", key.Replace('/', Path.DirectorySeparatorChar))));
            Assert.Equal(shouldInclude, status.LastDatabaseIncluded);
        }
        finally { root.Delete(recursive: true); }
    }
}
