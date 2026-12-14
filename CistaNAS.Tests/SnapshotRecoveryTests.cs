using System.Security.Cryptography;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Data;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public sealed class SnapshotRecoveryTests
{
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task NewHost_CanReadProtectedRecordFromSnapshotOnlyWhenDatabaseIsIncluded(bool includeDatabase, bool remoteFileStorage)
    {
        var root = Directory.CreateTempSubdirectory("cistanas-synthetic-snapshot-");
        try
        {
            string source = Directory.CreateDirectory(Path.Combine(root.FullName, "source")).FullName;
            string recovery = Directory.CreateDirectory(Path.Combine(root.FullName, "recovery")).FullName;
            string backup = Path.Combine(root.FullName, "backup");
            string path = Path.Combine(source, "cista.db");
            string restoredDb = Path.Combine(recovery, "restored.db");
            byte[] fixture = RandomNumberGenerator.GetBytes(65537);
            const string sentinel = "synthetic-test-record";
            const string protectorName = "backup-recovery-test";
            string protectedRecord;
            await using (var original = BuildProvider(path))
            {
                await using var scope = original.CreateAsyncScope();
                await DatabaseInitializer.InitializeAsync(scope.ServiceProvider.GetRequiredService<AppDbContext>(), NullLogger.Instance);
                protectedRecord = original.GetRequiredService<IDataProtectionProvider>().CreateProtector(protectorName).Protect(sentinel);
            }
            var storage = new LocalStorageProvider(remoteFileStorage ? Path.Combine(root.FullName, "fake-cloud") : source);
            await storage.WriteAtomicAsync("volumes/demo/synthetic-chunk", new MemoryStream(fixture));
            await storage.WriteAtomicAsync("volumes/demo/protected-record", new MemoryStream(System.Text.Encoding.UTF8.GetBytes(protectedRecord)));
            using var services = new ServiceCollection().BuildServiceProvider();
            var settings = new CistaNasOptions
            {
                DataRoot = source,
                Storage = new StorageOptions { Provider = remoteFileStorage ? "s3" : "local" },
                Database = new DatabaseOptions { Provider = "sqlite" },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backup, IncludeDatabase = includeDatabase, VerifyAfterWrite = true }
            };
            var service = new AutoBackupService(storage, Options.Create(settings), services, NullLogger<AutoBackupService>.Instance);
            var result = await service.RunOnceAsync();
            Assert.NotNull(result.LastSuccessfulBackupAt);
            Assert.Equal(includeDatabase, result.LastDatabaseIncluded);
            string snapshot = Assert.Single(Directory.GetDirectories(backup));
            Directory.Move(source, Path.Combine(root.FullName, "source-disconnected"));
            Assert.False(File.Exists(path));
            string archivedDb = Path.Combine(snapshot, "database", "database.sqlite");
            Assert.Equal(includeDatabase, File.Exists(archivedDb));
            if (includeDatabase) File.Copy(archivedDb, restoredDb);
            string archivedData = Path.Combine(snapshot, "objects", "volumes", "demo");
            Assert.Equal(SHA256.HashData(fixture), SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(archivedData, "synthetic-chunk"))));
            string restoredPayload = await File.ReadAllTextAsync(Path.Combine(archivedData, "protected-record"));
            await using var replacement = BuildProvider(restoredDb);
            await using var replacementScope = replacement.CreateAsyncScope();
            await DatabaseInitializer.InitializeAsync(replacementScope.ServiceProvider.GetRequiredService<AppDbContext>(), NullLogger.Instance);
            var protector = replacement.GetRequiredService<IDataProtectionProvider>().CreateProtector(protectorName);
            if (includeDatabase) Assert.Equal(sentinel, protector.Unprotect(restoredPayload));
            else Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(restoredPayload));
        }
        finally { root.Delete(recursive: true); }
    }

    private static ServiceProvider BuildProvider(string databasePath)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<AppDbContext>(o => o.UseSqlite($"Data Source={databasePath};Pooling=False",
            sql => sql.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        services.AddDataProtection().SetApplicationName("CistaNAS");
        services.AddSingleton<DatabaseDataProtectionRepository>();
        services.AddOptions<KeyManagementOptions>().Configure<DatabaseDataProtectionRepository>(
            (settings, repository) => settings.XmlRepository = repository);
        return services.BuildServiceProvider();
    }
}
