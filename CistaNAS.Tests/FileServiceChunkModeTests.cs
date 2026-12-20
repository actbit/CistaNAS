using System.Security.Cryptography;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

/// <summary>
/// FileService のチャンク暗号化モードの統合テスト。
/// ChunkStorage = "auto" + Storage.Provider = "s3" でチャンクモードを強制。
/// </summary>
public class FileServiceChunkModeTests : IAsyncDisposable
{
    private sealed class ThrowAfterFirstReadStream(byte[] data) : MemoryStream(data)
    {
        private int _reads;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _reads) > 1)
                throw new IOException("simulated upload interruption");
            return base.ReadAsync(buffer, cancellationToken);
        }
    }

    private readonly string _dataRoot;
    private readonly IServiceProvider _sp;
    private readonly VolumeService _vs;

    public FileServiceChunkModeTests()
    {
        (_sp, _dataRoot) = BuildChunkModeServices();
        _vs = _sp.GetRequiredService<VolumeService>();
    }

    private static (IServiceProvider sp, string dataRoot) BuildChunkModeServices()
    {
        var dataRoot = Path.Combine(Path.GetTempPath(), "cista-chunk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataRoot);
        var opt = new CistaNasOptions
        {
            DataRoot = dataRoot,
            Storage = new StorageOptions { Provider = "s3" }, // チャンクモードを強制
            Volume = new VolumeOptions
            {
                SectorSize = 512,
                KdfIterations = 10_000,
                KdfMemoryKiB = 8192, // テスト用に軽量な Argon2id パラメータ
                KdfTimeCost = 1,
                KdfParallelism = 1,
                ChunkStorage = "auto",
                ServerChunkSize = 65536, // テスト用に小さめ（64KB）
            },
            Auth = new AuthOptions { Pbkdf2Iterations = 10_000, Argon2MemoryKiB = 8192, Argon2TimeCost = 1, Argon2Parallelism = 1 },
        };
        var io = Options.Create(opt);
        var services = new ServiceCollection();

        var dbPath = Path.Combine(dataRoot, "test.db");
        var connStr = $"Data Source={dbPath};Mode=ReadWriteCreate;Cache=Shared;Pooling=False";
        services.AddDbContext<AppDbContext>(o => o.UseSqlite(connStr));

        services.AddIdentity<ApplicationUser, ApplicationRole>(o =>
        {
            o.Password.RequiredLength = 4;
            o.Password.RequireNonAlphanumeric = false;
            o.Password.RequireUppercase = false;
            o.Password.RequireLowercase = false;
            o.Password.RequireDigit = false;
            o.Lockout.AllowedForNewUsers = false;
            o.Lockout.MaxFailedAccessAttempts = 99;
            o.User.RequireUniqueEmail = false;
        })
        .AddEntityFrameworkStores<AppDbContext>()
        .AddDefaultTokenProviders();

        services.AddScoped<IPasswordHasher<ApplicationUser>, Argon2PasswordHasher>();

        services.AddSingleton<IStorageProvider>(sp =>
        {
            var o = sp.GetRequiredService<IOptions<CistaNasOptions>>().Value;
            return new LocalStorageProvider(o.DataRoot);
        });
        services.AddSingleton<IChunkStore>(sp =>
        {
            var storage = sp.GetRequiredService<IStorageProvider>();
            return new S3ChunkStore(storage);
        });
        services.AddSingleton(io);
        services.AddDataProtection();
        services.AddSingleton<V5GroupTransportKeyStore>();
        services.AddSingleton<CistaNAS.Web.Crypto.V7.V7GroupTransportKeyStore>();

        services.AddScoped<AccountService>();
        services.AddScoped<AuthService>();
        services.AddScoped<GroupService>();
        services.AddSingleton<InvitationService>();
        services.AddSingleton(new JwtSigningKey(new byte[32]));
        services.AddSingleton<VolumeMetadataStore>();
        services.AddSingleton<VolumeService>();
        services.AddScoped<JournalService>();
        services.AddScoped<FileService>();
        services.AddScoped<E2eeFileService>();
        services.AddLogging();

        var sp = services.BuildServiceProvider();
        using (var scope = sp.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            db.Database.EnsureCreated();
        }
        return (sp, dataRoot);
    }

    private FileService GetFileService()
    {
        using var scope = _sp.CreateAsyncScope();
        return scope.ServiceProvider.GetRequiredService<FileService>();
    }

    private async Task<string> MountEncryptedVol(string name)
    {
        await _vs.CreateAsync(name, "testuser", "testpw", encrypted: true);
        return name;
    }

    [Fact]
    public async Task UploadDownload_ChunkMode_Roundtrip()
    {
        string vol = await MountEncryptedVol("chunk-rt");
        var fs = GetFileService();
        byte[] data = RandomNumberGenerator.GetBytes(10000);

        using (var ms = new MemoryStream(data))
            await fs.UploadAsync(vol, "test.bin", ms, data.Length);

        var dl = await fs.DownloadAsync(vol, "test.bin");
        using var dlStream = dl.Stream;
        Assert.True(dlStream.CanSeek, "チャンクモードのダウンロードストリームは Seek 可能であること");
        byte[] result = new byte[dl.Length];
        await dlStream.ReadExactlyAsync(result);
        Assert.Equal(data, result);
    }

    [Fact]
    public async Task UploadDownload_ChunkMode_LargeFile()
    {
        string vol = await MountEncryptedVol("chunk-large");
        var fs = GetFileService();
        // 64KB * 3 + 余り → 複数チャンク
        byte[] data = RandomNumberGenerator.GetBytes(65536 * 3 + 12345);

        using (var ms = new MemoryStream(data))
            await fs.UploadAsync(vol, "large.bin", ms, data.Length);

        var dl = await fs.DownloadAsync(vol, "large.bin");
        using var dlStream = dl.Stream;
        Assert.Equal(data.Length, dl.Length);

        byte[] result = new byte[data.Length];
        await dlStream.ReadExactlyAsync(result);
        Assert.Equal(data, result);
    }

    [Fact]
    public async Task Upload_ChunkMode_Overwrite()
    {
        string vol = await MountEncryptedVol("chunk-overwrite");
        var fs = GetFileService();

        byte[] data1 = RandomNumberGenerator.GetBytes(100000);
        using (var ms = new MemoryStream(data1))
            await fs.UploadAsync(vol, "file.bin", ms, data1.Length);

        byte[] data2 = RandomNumberGenerator.GetBytes(50000);
        using (var ms = new MemoryStream(data2))
            await fs.UploadAsync(vol, "file.bin", ms, data2.Length);

        var dl = await fs.DownloadAsync(vol, "file.bin");
        using var dlStream = dl.Stream;
        Assert.Equal(50000, dl.Length);
        byte[] result = new byte[50000];
        await dlStream.ReadExactlyAsync(result);
        Assert.Equal(data2, result);
    }

    [Fact]
    public async Task Upload_ChunkMode_FailureRemovesTemporaryChunks()
    {
        string vol = await MountEncryptedVol("chunk-failure-cleanup");
        var fs = GetFileService();
        var storage = _sp.GetRequiredService<IStorageProvider>();
        byte[] data = RandomNumberGenerator.GetBytes(100000);
        await using var interrupted = new ThrowAfterFirstReadStream(data);

        await Assert.ThrowsAsync<IOException>(() =>
            fs.UploadAsync(vol, "failed.bin", interrupted, data.Length));

        Assert.Empty(await storage.ListAsync($"{vol}/chunks"));
    }

    [Fact]
    public async Task Delete_ChunkMode_CleansChunks()
    {
        string vol = await MountEncryptedVol("chunk-delete");
        var fs = GetFileService();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();

        byte[] data = RandomNumberGenerator.GetBytes(100000);
        FileMetadata uploaded;
        using (var ms = new MemoryStream(data))
            uploaded = await fs.UploadAsync(vol, "todelete.bin", ms, data.Length);
        string objectId = Assert.IsType<string>(uploaded.ChunkObjectId);

        // チャンクが存在することを確認
        var chunksBefore = await chunkStore.ListChunksAsync(vol, objectId);
        Assert.NotEmpty(chunksBefore);

        await fs.DeleteAsync(vol, "todelete.bin");

        // チャンクが削除されていること
        var chunksAfter = await chunkStore.ListChunksAsync(vol, objectId);
        Assert.Empty(chunksAfter);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Patch_ChunkMode_UsesCopyOnWriteAndPreservesUntouchedBytes(bool encrypted)
    {
        string vol = "chunk-patch-" + encrypted.ToString().ToLowerInvariant();
        await _vs.CreateAsync(vol, "testuser", "testpw", encrypted);
        var fs = GetFileService();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();
        byte[] original = RandomNumberGenerator.GetBytes(65536 * 2 + 123);

        FileMetadata uploaded;
        using (var input = new MemoryStream(original))
            uploaded = await fs.UploadAsync(vol, "patch.bin", input, original.Length);

        byte[] patch = RandomNumberGenerator.GetBytes(70000);
        byte[] expected = original.ToArray();
        patch.CopyTo(expected, 32000);
        FileMetadata updated;
        using (var input = new MemoryStream(patch))
            updated = await fs.PatchRangeAsync(vol, "patch.bin", 32000, input, patch.Length);

        Assert.NotEqual(uploaded.ChunkObjectId, updated.ChunkObjectId);
        Assert.Empty(await chunkStore.ListChunksAsync(vol, Assert.IsType<string>(uploaded.ChunkObjectId)));

        var download = await fs.DownloadAsync(vol, "patch.bin");
        await using var stream = download.Stream;
        byte[] actual = new byte[download.Length];
        await stream.ReadExactlyAsync(actual);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public async Task Download_ChunkMode_SeekableStream()
    {
        string vol = await MountEncryptedVol("chunk-seek");
        var fs = GetFileService();
        byte[] data = RandomNumberGenerator.GetBytes(65536 * 2);

        using (var ms = new MemoryStream(data))
            await fs.UploadAsync(vol, "seekable.bin", ms, data.Length);

        var dl = await fs.DownloadAsync(vol, "seekable.bin");
        using var stream = dl.Stream;

        Assert.True(stream.CanSeek);
        Assert.Equal(data.Length, stream.Length);

        // Seek + Read の動作確認
        stream.Seek(50000, SeekOrigin.Begin);
        byte[] partial = new byte[1000];
        stream.ReadExactly(partial);
        byte[] expected = data[50000..51000];
        Assert.Equal(expected, partial);

        // End からの Seek
        stream.Seek(-500, SeekOrigin.End);
        byte[] tail = new byte[500];
        stream.ReadExactly(tail);
        Assert.Equal(data[^500..], tail);
    }

    [Fact]
    public async Task UploadDownload_ChunkMode_EmptyFile()
    {
        string vol = await MountEncryptedVol("chunk-empty");
        var fs = GetFileService();

        // 0 バイトファイルのアップロード
        using (var ms = new MemoryStream())
            await fs.UploadAsync(vol, "empty.bin", ms, 0);

        var dl = await fs.DownloadAsync(vol, "empty.bin");
        using var dlStream = dl.Stream;
        Assert.Equal(0, dl.Length);

        byte[] buf = new byte[1];
        int n = dlStream.Read(buf, 0, 1);
        Assert.Equal(0, n);
    }

    [Fact]
    public async Task Patch_ChunkMode_NewFile_GeneratesKeySalt_AndAvoidsCrossFileCiphertextCollision()
    {
        // 回帰: PATCH 経由で新規作成したファイル（Dokan クライアントの新規書き込み主経路）が
        // レガシー形式（KeySalt=null、マスターキー直用）に固定され、別ファイルの同一位置
        // チャンクと XTS tweak が衝突して同一暗号文になる（C⊕C = P⊕P 漏洩）。
        string vol = await MountEncryptedVol("chunk-patch-salt");
        var fs = GetFileService();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();
        byte[] content = new byte[1000]; // 両ファイルに同一平文を書く

        FileMetadata f1, f2;
        using (var ms = new MemoryStream(content))
            f1 = await fs.PatchRangeAsync(vol, "a.bin", 0, ms, content.Length);
        using (var ms = new MemoryStream(content))
            f2 = await fs.PatchRangeAsync(vol, "b.bin", 0, ms, content.Length);

        // 新規ファイルでもソルトが生成され、レガシー（null）に固定されない
        Assert.NotNull(f1.KeySalt);
        Assert.NotNull(f2.KeySalt);
        Assert.NotEqual(f1.KeySalt, f2.KeySalt);

        // 別ファイルの同一位置チャンクは別暗号文（ファイルスコープ鍵で tweak 衝突なし）
        byte[]? c1 = await chunkStore.ReadChunkAsync(vol, Assert.IsType<string>(f1.ChunkObjectId), 0);
        byte[]? c2 = await chunkStore.ReadChunkAsync(vol, Assert.IsType<string>(f2.ChunkObjectId), 0);
        Assert.NotNull(c1);
        Assert.NotNull(c2);
        Assert.NotEqual(c1, c2);

        // 両ファイルとも正しく復号できる
        foreach (var (name, expected) in new[] { ("a.bin", content), ("b.bin", content) })
        {
            var dl = await fs.DownloadAsync(vol, name);
            await using var stream = dl.Stream;
            byte[] actual = new byte[dl.Length];
            await stream.ReadExactlyAsync(actual);
            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public async Task Patch_ChunkMode_EmptyCreate_StoresKeySaltForLaterPatches()
    {
        // 回帰: 空ファイル作成（contentLength == 0）で KeySalt=null のメタデータが作られると、
        // 後続の PATCH がレガシー形式に固定される。空作成時点でソルトを確定させる。
        string vol = await MountEncryptedVol("chunk-empty-salt");
        var fs = GetFileService();

        FileMetadata empty;
        using (var ms = new MemoryStream())
            empty = await fs.PatchRangeAsync(vol, "empty.bin", 0, ms, 0);
        Assert.NotNull(empty.KeySalt);

        // 後続の PATCH は空作成時のソルトを引き継ぐ（暗号化して正しく復号できる）
        byte[] content = new byte[5000];
        for (int i = 0; i < content.Length; i++) content[i] = (byte)(i % 251);
        FileMetadata updated;
        using (var ms = new MemoryStream(content))
            updated = await fs.PatchRangeAsync(vol, "empty.bin", 0, ms, content.Length);

        Assert.Equal(empty.KeySalt, updated.KeySalt);

        var dl = await fs.DownloadAsync(vol, "empty.bin");
        await using var stream = dl.Stream;
        byte[] actual = new byte[dl.Length];
        await stream.ReadExactlyAsync(actual);
        Assert.Equal(content, actual);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task PublishedUpdate_RetriesOldChunkDeletion(bool partialUpdate, bool cancelAfterSave)
    {
        string volume = await MountEncryptedVol("old-chunk-retry");
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var chunks = new E2eeFileTests.TransientCleanupStore(_sp.GetRequiredService<IChunkStore>());
        using var cancellation = new CancellationTokenSource();
        var guardedStorage = new E2eeFileTests.CancelAfterCatalogStorage(storage, cancellation);
        using var scope = _sp.CreateAsyncScope();
        var service = new FileService(_vs, scope.ServiceProvider.GetRequiredService<JournalService>(), guardedStorage, chunks);
        using (var original = new MemoryStream(new byte[128]))
            await service.UploadAsync(volume, "test.bin", original, 128);
        chunks.FailNextDelete = true;
        guardedStorage.CancelAfterSave = cancelAfterSave;
        byte[] replacement = Enumerable.Repeat((byte)42, partialUpdate ? 1 : 128).ToArray();
        using (var content = new MemoryStream(replacement))
        {
            Task update = partialUpdate
                ? service.PatchRangeAsync(volume, "test.bin", 5, content, 1, cancellation.Token)
                : service.UploadAsync(volume, "test.bin", content, 128, cancellation.Token);
            if (cancelAfterSave) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => update);
            else await update;
        }
        Assert.Single(await storage.ListAsync($"{volume}/chunks/"));
        Assert.Equal(2, chunks.DeleteAttempts);
        if (cancelAfterSave) await service.RecoverAsync(volume);
        var download = await service.DownloadAsync(volume, "test.bin");
        using (download.Stream)
        {
            byte[] actual = new byte[128];
            await download.Stream.ReadExactlyAsync(actual);
            byte[] expected = partialUpdate ? new byte[128] : replacement;
            if (partialUpdate) expected[5] = 42;
            Assert.Equal(expected, actual);
        }
    }

    [Theory]
    [InlineData("upload")]
    [InlineData("patch")]
    [InlineData("delete")]
    public async Task ChunkMutation_WaitsForBackupSnapshot(string operation)
    {
        using var ct = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        string volume = await MountEncryptedVol("backup-guard");
        var files = GetFileService();
        byte[] original = [1, 2, 3];
        await files.UploadAsync(volume, "edit.bin", new MemoryStream(original), original.Length, ct.Token);
        var storage = _sp.GetRequiredService<IStorageProvider>();
        string[] oldChunks = (await storage.ListAsync($"{volume}/chunks/", ct.Token)).ToArray();
        Assert.Single(oldChunks);

        using var current = new MemoryStream([42]);
        Task mutation;
        using (await _vs.AcquireBackupLockAsync(ct.Token))
        {
            mutation = operation switch
            {
                "upload" => files.UploadAsync(volume, "edit.bin", current, 1, ct.Token),
                "patch" => files.PatchRangeAsync(volume, "edit.bin", 0, current, 1, ct.Token),
                _ => files.DeleteAsync(volume, "edit.bin", ct.Token),
            };
            // The file gate was free: dispatch must stop before the journal and object mutations.
            Assert.False(mutation.IsCompleted);
            Assert.Equal(oldChunks, (await storage.ListAsync($"{volume}/chunks/", ct.Token)).ToArray());
            Assert.Equal(0, current.Position);
        }
        await mutation;
        var remaining = (await storage.ListAsync($"{volume}/chunks/", ct.Token)).ToArray();
        Assert.DoesNotContain(oldChunks[0], remaining);
        if (operation == "delete")
            Assert.Empty(remaining);
        else
        {
            Assert.Single(remaining);
            var updated = await files.DownloadAsync(volume, "edit.bin", ct.Token);
            using var stream = updated.Stream;
            byte[] actual = new byte[updated.Length];
            await stream.ReadExactlyAsync(actual, ct.Token);
            Assert.Equal(operation == "upload" ? new byte[] { 42 } : new byte[] { 42, 2, 3 }, actual);
        }
    }

    [Fact]
    public async Task RepeatedBackups_WaitForEachActiveChunkUpload()
    {
        using var ct = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        string volume = await MountEncryptedVol("backup-drain");
        var files = GetFileService();
        for (int i = 0; i < 2; i++)
        {
            using var input = new PausedUploadStream();
            Task upload = files.UploadAsync(volume, $"file{i}.bin", input, 1, ct.Token);
            await input.Started.Task.WaitAsync(ct.Token);
            Task<IDisposable> backup = _vs.AcquireBackupLockAsync(ct.Token);
            bool finishedBeforeUpload = backup.IsCompleted;
            input.Resume();
            using (await backup)
                await upload;
            Assert.False(finishedBeforeUpload);
        }
    }

    private sealed class PausedUploadStream() : MemoryStream([42])
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Resume() => _resume.TrySetResult();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await _resume.Task.WaitAsync(cancellationToken);
            return await base.ReadAsync(buffer, cancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var v in await _vs.ListAllAsync())
        {
            try
            {
                var header = await _vs.GetVolumeHeaderAsync(v.Name);
                await _vs.LockAsync(v.Name, header.OwnerUser);
            }
            catch (Exception) { }
        }
        try { if (Directory.Exists(_dataRoot)) Directory.Delete(_dataRoot, recursive: true); } catch (Exception) { }
    }
}
