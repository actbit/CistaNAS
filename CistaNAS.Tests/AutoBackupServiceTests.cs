using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public sealed class AutoBackupServiceTests
{
    [Fact]
    public async Task RunOnce_CreatesVerifiedSnapshotIncludingSqliteBackup()
    {
        string root = CreateTempDirectory();
        try
        {
            string dataRoot = Path.Combine(root, "data");
            string backupRoot = Path.Combine(root, "backups");
            var options = new CistaNasOptions
            {
                DataRoot = dataRoot,
                Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = "sqlite" },
                Backup = new BackupOptions
                {
                    Enabled = true,
                    DestinationPath = backupRoot,
                    RetentionCount = 3,
                    VerifyAfterWrite = true,
                },
            };
            var storage = new LocalStorageProvider(dataRoot);
            await storage.WriteAtomicAsync("volumes/demo/volume.json",
                new MemoryStream("""{"name":"demo"}"""u8.ToArray()));
            byte[] volumeData = "encrypted-volume-data"u8.ToArray();
            await storage.WriteAtomicAsync("volumes/demo/volume.dat", new MemoryStream(volumeData));

            await using (var db = new SqliteConnection($"Data Source={Path.Combine(dataRoot, "cista.db")}"))
            {
                await db.OpenAsync();
                await using var command = db.CreateCommand();
                command.CommandText = "CREATE TABLE marker (value TEXT NOT NULL); INSERT INTO marker VALUES ('ok');";
                await command.ExecuteNonQueryAsync();
            }

            using var provider = new ServiceCollection().BuildServiceProvider();
            var service = new AutoBackupService(
                storage,
                Options.Create(options),
                provider,
                NullLogger<AutoBackupService>.Instance);

            AutoBackupStatus status = await service.RunOnceAsync();

            Assert.True(status.Enabled);
            Assert.Equal(2, status.LastObjectCount);
            Assert.True(status.LastDatabaseIncluded);
            Assert.Equal(1, status.SnapshotCount);
            Assert.NotNull(status.LastSuccessfulBackupAt);

            string snapshot = Assert.Single(Directory.GetDirectories(backupRoot));
            string manifestPath = Path.Combine(snapshot, "manifest.json");
            Assert.True(File.Exists(manifestPath));
            Assert.Equal(
                """{"name":"demo"}"""u8.ToArray(),
                await File.ReadAllBytesAsync(Path.Combine(snapshot, "objects", "volumes", "demo", "volume.json")));
            Assert.Equal(volumeData,
                await File.ReadAllBytesAsync(Path.Combine(snapshot, "volume-data", "volumes", "demo", "volume.dat")));

            await using var restored = new SqliteConnection($"Data Source={Path.Combine(snapshot, "database", "database.sqlite")}");
            await restored.OpenAsync();
            await using var query = restored.CreateCommand();
            query.CommandText = "SELECT value FROM marker";
            Assert.Equal("ok", (string?)await query.ExecuteScalarAsync());
        }
        finally
        {
            DeleteDirectory(root);
        }
    }

    [Fact]
    public async Task RunOnce_PrunesOldSnapshotsAccordingToRetention()
    {
        string root = CreateTempDirectory();
        try
        {
            string dataRoot = Path.Combine(root, "data");
            string backupRoot = Path.Combine(root, "backups");
            var options = new CistaNasOptions
            {
                DataRoot = dataRoot,
                Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = "postgresql" },
                Backup = new BackupOptions
                {
                    Enabled = true,
                    DestinationPath = backupRoot,
                    RetentionCount = 1,
                    IncludeDatabase = false,
                },
            };
            var storage = new LocalStorageProvider(dataRoot);
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream("one"u8.ToArray()));
            using var provider = new ServiceCollection().BuildServiceProvider();
            var service = new AutoBackupService(
                storage,
                Options.Create(options),
                provider,
                NullLogger<AutoBackupService>.Instance);

            await service.RunOnceAsync();
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream("two"u8.ToArray()));
            await service.RunOnceAsync();

            string[] snapshots = Directory.GetDirectories(backupRoot);
            Assert.Single(snapshots);
            Assert.Equal("two"u8.ToArray(),
                await File.ReadAllBytesAsync(Path.Combine(snapshots[0], "objects", "marker.txt")));
        }
        finally
        {
            DeleteDirectory(root);
        }
    }

    private static string CreateTempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "cistanas-backup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch
        {
            // テスト後の一時領域は best effort で削除する。
        }
    }
}
