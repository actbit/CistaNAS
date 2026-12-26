using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using CistaNAS.Web.Configuration;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public sealed class AutoBackupServiceTests
{
    [Theory]
    [InlineData("v8/objects/fixture/retained")]
    [InlineData("v8/sequential-objects/fixture/retained")]
    [InlineData("v8/delta-objects/fixture/retained")]
    [InlineData("v8/delta-overlay/fixture/retained")]
    [InlineData("v8/initial-overlay-objects/fixture/retained")]
    [InlineData("v8/future-format/fixture/retained")]
    [InlineData("V8/initial-overlay-objects/fixture/retained")]
    [InlineData("v8")]
    public async Task RunOnce_RefusesUnpairedV8ObjectsWithoutPruningPreviousSnapshot(string v8Key)
    {
        string root = CreateTempDirectory();
        try
        {
            string data = Path.Combine(root, "data"), backups = Path.Combine(root, "backups");
            var storage = new LocalStorageProvider(data);
            using var provider = new ServiceCollection().BuildServiceProvider();
            using var backup = new AutoBackupService(storage, Options.Create(new CistaNasOptions
            {
                DataRoot = data, Storage = new StorageOptions { Provider = "local" },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backups, IncludeDatabase = false, RetentionCount = 1 },
            }), provider, NullLogger<AutoBackupService>.Instance);
            byte[] legacy = "fixture legacy backup"u8.ToArray(), retained = "generated opaque test bytes"u8.ToArray();
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream(legacy));
            var first = await backup.RunOnceAsync();
            string previous = Assert.Single(Directory.GetDirectories(backups));
            byte[] manifest = await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json"));
            await storage.WriteAtomicAsync(v8Key, new MemoryStream(retained));
            var failure = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => backup.RunOnceAsync());
            Assert.Contains("V8", failure.Message);
            var status = backup.GetStatus();
            Assert.Equal(first.LastSuccessfulBackupAt, status.LastSuccessfulBackupAt);
            Assert.Equal(1, status.SnapshotCount);
            Assert.Equal(1, status.ConsecutiveFailures);
            Assert.Contains("V8", status.LastError);
            Assert.Equal(previous, Assert.Single(Directory.GetDirectories(backups)));
            Assert.Equal(manifest, await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json")));
            Assert.Equal(legacy, await File.ReadAllBytesAsync(Path.Combine(previous, "objects", "marker.txt")));
            Assert.Equal(retained, await storage.ReadAsync(v8Key));
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task RunOnce_RefusesUnpairedV8AuthorityBeforeAnyObjectExists()
    {
        string root = CreateTempDirectory();
        try
        {
            string data = Path.Combine(root, "data"), backups = Path.Combine(root, "backups");
            var storage = new LocalStorageProvider(data);
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream("legacy fixture"u8.ToArray()));
            using var provider = new ServiceCollection().AddDbContext<AppDbContext>(o =>
                o.UseSqlite($"Data Source={Path.Combine(data, "cista.db")};Pooling=False",
                    m => m.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"))).BuildServiceProvider();
            const string owner = "backup-guard-fixture-owner";
            Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
            await using (var setup = provider.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                await db.Database.MigrateAsync();
                db.Users.Add(new() { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
                await db.SaveChangesAsync();
            }
            using var backup = new AutoBackupService(storage, Options.Create(new CistaNasOptions
            {
                DataRoot = data, Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = Path.Combine(data, "cista.db") },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backups, IncludeDatabase = false, RetentionCount = 1 },
            }), provider, NullLogger<AutoBackupService>.Instance);
            var first = await backup.RunOnceAsync();
            string previous = Assert.Single(Directory.GetDirectories(backups));
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            await using (var setup = provider.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db).CreateAsync(deployment, owner, volume, wrap));
            }
            Assert.Empty(await storage.ListAsync("v8/"));
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() => backup.RunOnceAsync());
            var status = backup.GetStatus();
            Assert.Equal(first.LastSuccessfulBackupAt, status.LastSuccessfulBackupAt);
            Assert.Contains("V8", status.LastError);
            Assert.Equal(previous, Assert.Single(Directory.GetDirectories(backups)));
            await using var verify = provider.CreateAsyncScope();
            Assert.Single(await verify.ServiceProvider.GetRequiredService<AppDbContext>()
                .V8VolumeAuthorities.AsNoTracking().ToArrayAsync());
        }
        finally { DeleteDirectory(root); }
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task RunOnce_RefusesUnpairedCanonicalServerWraps(bool marker, bool includeDatabase)
    {
        string root = CreateTempDirectory();
        try
        {
            string data = Path.Combine(root, "data"), backups = Path.Combine(root, "backups");
            var storage = new LocalStorageProvider(data);
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream("legacy fixture"u8.ToArray()));
            using var provider = new ServiceCollection().AddDbContext<AppDbContext>(o =>
                o.UseSqlite($"Data Source={Path.Combine(data, "cista.db")};Pooling=False",
                    m => m.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"))).BuildServiceProvider();
            const string account = "canonical-backup-test";
            await using (var setup = provider.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                await db.Database.MigrateAsync();
                db.Users.Add(new() { Id = account, UserName = account, NormalizedUserName = account.ToUpperInvariant() });
                await db.SaveChangesAsync();
            }
            using var backup = new AutoBackupService(storage, Options.Create(new CistaNasOptions
            {
                DataRoot = data, Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = Path.Combine(data, "cista.db") },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backups, IncludeDatabase = includeDatabase, RetentionCount = 1 },
            }), provider, NullLogger<AutoBackupService>.Instance);
            var first = await backup.RunOnceAsync();
            string previous = Assert.Single(Directory.GetDirectories(backups));
            byte[] manifest = await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json"));
            await using (var setup = provider.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                if (marker)
                    db.Add(new ServerVolumePasswordWrapImportMarker { VolumeId = Guid.NewGuid() });
                else
                    db.Add(new ServerVolumePasswordWrapRecord
                    {
                        VolumeId = Guid.NewGuid(), AccountId = account, Version = Guid.NewGuid(),
                        EncodedWrap = "opaque synthetic record"u8.ToArray()
                    });
                await db.SaveChangesAsync();
            }
            var failure = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => backup.RunOnceAsync());
            Assert.Contains("サーバー暗号化", failure.Message);
            var status = backup.GetStatus();
            Assert.Equal(first.LastSuccessfulBackupAt, status.LastSuccessfulBackupAt);
            Assert.Contains("サーバー暗号化", status.LastError);
            Assert.Equal(previous, Assert.Single(Directory.GetDirectories(backups)));
            Assert.Equal(manifest, await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json")));
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task RunOnce_RefusesStorageOnlyCanonicalAdmissionEvenWithoutDatabase()
    {
        string root = CreateTempDirectory();
        try
        {
            string data = Path.Combine(root, "data"), backups = Path.Combine(root, "backups");
            var storage = new LocalStorageProvider(data);
            await storage.WriteAtomicAsync("marker.txt", new MemoryStream("ordinary synthetic data"u8.ToArray()));
            using var provider = new ServiceCollection().BuildServiceProvider();
            using var backup = new AutoBackupService(storage, Options.Create(new CistaNasOptions
            {
                DataRoot = data, Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = "postgresql" },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backups, IncludeDatabase = false, RetentionCount = 1 },
            }), provider, NullLogger<AutoBackupService>.Instance);
            var first = await backup.RunOnceAsync();
            string previous = Assert.Single(Directory.GetDirectories(backups));
            byte[] manifest = await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json"));
            byte[] admission = JsonSerializer.SerializeToUtf8Bytes(new ServerVolumeCanonicalRuntimeAdmission.StorageState(
                Guid.NewGuid(), new string('A', 64), null, Guid.NewGuid()));
            using (var input = new MemoryStream(admission, writable: false))
                await storage.WriteAtomicAsync(CanonicalStorageAdmission.Key, input);
            var failure = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => backup.RunOnceAsync());
            Assert.Contains("サーバー暗号化", failure.Message);
            Assert.Equal(first.LastSuccessfulBackupAt, backup.GetStatus().LastSuccessfulBackupAt);
            Assert.Equal(previous, Assert.Single(Directory.GetDirectories(backups)));
            Assert.Equal(manifest, await File.ReadAllBytesAsync(Path.Combine(previous, "manifest.json")));
            Assert.Equal(admission, await storage.ReadAsync(CanonicalStorageAdmission.Key));
        }
        finally { DeleteDirectory(root); }
    }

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

            // Match VolumeService: a mounted volume keeps an open writer while the snapshot copies.
            using var mounted = new FileStream(Path.Combine(dataRoot, "volumes", "demo", "volume.dat"),
                FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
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
    public async Task RunOnce_SkipsHeldLocalCatalogLocksButKeepsCatalogData()
    {
        string root = CreateTempDirectory();
        try
        {
            string data = Path.Combine(root, "data");
            string backups = Path.Combine(root, "backups");
            var storage = new LocalStorageProvider(data);
            byte[] catalog = """{"revision":7}"""u8.ToArray();
            await storage.WriteAtomicAsync("vault/catalog-e2ee.json", new MemoryStream(catalog));
            await storage.WriteAtomicAsync("catalog/volume.json", new MemoryStream(catalog));
            await storage.WriteAtomicAsync("catalog-e2ee/retained", new MemoryStream(catalog));
            using var ordinaryLock = await storage.AcquireLockAsync("catalog/other");
            using var encryptedLock = await storage.AcquireLockAsync("catalog-e2ee/vault");
            using var provider = new ServiceCollection().BuildServiceProvider();
            var backup = new AutoBackupService(storage, Options.Create(new CistaNasOptions
            {
                DataRoot = data,
                Storage = new StorageOptions { Provider = "local" },
                Backup = new BackupOptions { Enabled = true, DestinationPath = backups, IncludeDatabase = false, VerifyAfterWrite = true },
            }), provider, NullLogger<AutoBackupService>.Instance);

            await backup.RunOnceAsync();

            string objects = Path.Combine(Assert.Single(Directory.GetDirectories(backups)), "objects");
            Assert.False(File.Exists(Path.Combine(objects, "catalog", "other")));
            Assert.False(File.Exists(Path.Combine(objects, "catalog-e2ee", "vault")));
            foreach (var relative in new[] { "vault/catalog-e2ee.json", "catalog/volume.json", "catalog-e2ee/retained" })
                Assert.Equal(catalog, await File.ReadAllBytesAsync(Path.Combine(objects, relative)));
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

    [Fact]
    public async Task RunOnce_PrunesOnlyMatchingStorageIdentityInSharedBackupDirectory()
    {
        string root = CreateTempDirectory();
        try
        {
            string sourceRoot = Path.Combine(root, "source");
            string recoveryRoot = Path.Combine(root, "recovery");
            string backups = Path.Combine(root, "backups");
            var source = new LocalStorageProvider(sourceRoot);
            var recovery = new LocalStorageProvider(recoveryRoot);
            Assert.NotEqual(source.RecoveryIdentity, recovery.RecoveryIdentity);
            using var provider = new ServiceCollection().BuildServiceProvider();

            AutoBackupService Create(LocalStorageProvider storage, string dataRoot) => new(storage,
                Options.Create(new CistaNasOptions
                {
                    DataRoot = dataRoot,
                    Storage = new StorageOptions { Provider = "local" },
                    Backup = new BackupOptions
                    {
                        Enabled = true,
                        DestinationPath = backups,
                        RetentionCount = 1,
                        IncludeDatabase = false,
                        VerifyAfterWrite = true,
                    },
                }), provider, NullLogger<AutoBackupService>.Instance);

            using var sourceBackup = Create(source, sourceRoot);
            byte[] original = "source-history"u8.ToArray();
            using (var input = new MemoryStream(original))
                await source.WriteAtomicAsync("marker.txt", input);
            await sourceBackup.RunOnceAsync();
            string sourceSnapshot = Assert.Single(Directory.GetDirectories(backups));
            string sourceManifestPath = Path.Combine(sourceSnapshot, "manifest.json");
            byte[] sourceManifest = await File.ReadAllBytesAsync(sourceManifestPath);
            Assert.Equal(source.RecoveryIdentity,
                JsonSerializer.Deserialize<BackupManifest>(sourceManifest)!.StorageIdentity);
            string sourcePayloadPath = Path.Combine(sourceSnapshot, "objects", "marker.txt");
            Assert.Equal(original, await File.ReadAllBytesAsync(sourcePayloadPath));

            // A parseable old manifest without an identity cannot prove it belongs to this store.
            string unscopedSnapshot = Path.Combine(backups, "unscoped");
            Directory.CreateDirectory(unscopedSnapshot);
            string unscopedPath = Path.Combine(unscopedSnapshot, "manifest.json");
            var unscopedManifest = JsonNode.Parse(sourceManifest)!.AsObject();
            Assert.True(unscopedManifest.Remove(nameof(BackupManifest.StorageIdentity)));
            await File.WriteAllTextAsync(unscopedPath, unscopedManifest.ToJsonString());

            // Reuse the existing backup destination, like a recovered server on another data root.
            using var recoveryBackup = Create(recovery, recoveryRoot);
            using (var restored = File.OpenRead(sourcePayloadPath))
                await recovery.WriteAtomicAsync("marker.txt", restored);
            await recoveryBackup.RunOnceAsync();
            Assert.True(Directory.Exists(sourceSnapshot), "The first recovery backup pruned the source history.");
            Assert.True(File.Exists(unscopedPath));

            string olderRecovery = Assert.Single(Directory.GetDirectories(backups)
                .Where(path => path != sourceSnapshot && path != unscopedSnapshot));
            string olderManifestPath = Path.Combine(olderRecovery, "manifest.json");
            var olderManifest = JsonSerializer.Deserialize<BackupManifest>(
                await File.ReadAllBytesAsync(olderManifestPath))!;
            Assert.Equal(recovery.RecoveryIdentity, olderManifest.StorageIdentity);
            // Make the ordering deterministic even on environments with coarse UTC clocks.
            await File.WriteAllBytesAsync(olderManifestPath, JsonSerializer.SerializeToUtf8Bytes(
                olderManifest with { CreatedAt = DateTimeOffset.UnixEpoch }));

            byte[] updated = "recovery-history"u8.ToArray();
            using (var input = new MemoryStream(updated))
                await recovery.WriteAtomicAsync("marker.txt", input);
            await recoveryBackup.RunOnceAsync();

            Assert.False(Directory.Exists(olderRecovery));
            Assert.Equal(sourceManifest, await File.ReadAllBytesAsync(sourceManifestPath));
            Assert.Equal(original, await File.ReadAllBytesAsync(sourcePayloadPath));
            Assert.True(File.Exists(unscopedPath));
            string latest = Assert.Single(Directory.GetDirectories(backups)
                .Where(path => path != sourceSnapshot && path != unscopedSnapshot));
            Assert.Equal(recovery.RecoveryIdentity, JsonSerializer.Deserialize<BackupManifest>(
                await File.ReadAllBytesAsync(Path.Combine(latest, "manifest.json")))!.StorageIdentity);
            Assert.Equal(updated, await File.ReadAllBytesAsync(Path.Combine(latest, "objects", "marker.txt")));
        }
        finally
        {
            DeleteDirectory(root);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RunOnce_StreamsStorageAndDoesNotPublishCancelledSnapshots(bool cancelMidCopy)
    {
        string root = CreateTempDirectory();
        try
        {
            string backupRoot = Path.Combine(root, "backups");
            using var cancel = new CancellationTokenSource();
            var storage = new StreamingBackupStorage(cancelMidCopy ? cancel : null);
            var options = new CistaNasOptions
            {
                DataRoot = Path.Combine(root, "data"),
                Database = new DatabaseOptions { Provider = "postgresql" },
                Backup = new BackupOptions
                {
                    Enabled = true, DestinationPath = backupRoot, IncludeDatabase = false,
                    VerifyAfterWrite = true,
                },
            };
            using var provider = new ServiceCollection().BuildServiceProvider();
            var service = new AutoBackupService(
                storage, Options.Create(options), provider, NullLogger<AutoBackupService>.Instance);

            if (cancelMidCopy)
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.RunOnceAsync(cancel.Token));
                Assert.Empty(Directory.EnumerateDirectories(backupRoot));
                Assert.Null(service.GetStatus().LastSuccessfulBackupAt);
                return;
            }

            var status = await service.RunOnceAsync(cancel.Token);
            Assert.Equal(StreamingBackupStorage.TotalBytes, status.LastBytes);
            string snapshot = Assert.Single(Directory.GetDirectories(backupRoot));
            string path = Path.Combine(snapshot, "objects", "catalog.bin");
            await using var file = File.OpenRead(path);
            using var manifest = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(snapshot, "manifest.json")));
            var entry = Assert.Single(manifest.RootElement.GetProperty("Files").EnumerateArray());
            Assert.Equal(file.Length, entry.GetProperty("Length").GetInt64());
            Assert.Equal(Convert.ToHexString(await SHA256.HashDataAsync(file)), entry.GetProperty("Sha256").GetString());
        }
        finally { DeleteDirectory(root); }
    }

    private sealed class StreamingBackupStorage(CancellationTokenSource? cancel) : IStorageProvider
    {
        private const int BufferSize = 64 * 1024;
        public const long TotalBytes = BufferSize * 16L + 17;
        public string RecoveryIdentity => "streaming-backup-fixture";

        public Task<byte[]?> ReadAsync(string blobPath, CancellationToken ct = default)
            => throw new InvalidOperationException("Backup must not buffer an object via ReadAsync.");

        public async Task<bool> CopyToAsync(string blobPath, Stream destination, CancellationToken ct = default)
        {
            if (blobPath == CanonicalStorageAdmission.Key) return false; // exact missing marker, not buffered data
            Assert.Equal("catalog.bin", blobPath);
            var bytes = new byte[BufferSize];
            Array.Fill(bytes, (byte)37);
            for (long remaining = TotalBytes; remaining > 0; remaining -= BufferSize)
            {
                await destination.WriteAsync(bytes.AsMemory(0, (int)Math.Min(remaining, BufferSize)), ct);
                cancel?.Cancel();
                ct.ThrowIfCancellationRequested();
            }
            return true;
        }

        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<string>>(["catalog.bin"]);
        public Task<IDisposable> AcquireLockAsync(string lockPath, CancellationToken ct = default)
            => Task.FromResult<IDisposable>(new MemoryStream());
        public void RemoveLock(string lockPath) { }
        public Task WriteAsync(string blobPath, Stream content, CancellationToken ct = default)
            => throw new NotSupportedException();
        public Task WriteAtomicAsync(string blobPath, Stream content, CancellationToken ct = default)
            => throw new NotSupportedException();
        public Task DeleteAsync(string blobPath, CancellationToken ct = default)
            => throw new NotSupportedException();
        public Task<bool> ExistsAsync(string blobPath, CancellationToken ct = default)
            => throw new NotSupportedException();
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
