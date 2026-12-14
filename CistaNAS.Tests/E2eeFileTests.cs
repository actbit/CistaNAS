using System.Security.Cryptography;
using System.Text.Json.Nodes;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public partial class E2eeFileTests : IAsyncDisposable
{
    private readonly string _dataRoot;
    private readonly IServiceProvider _sp;
    private readonly VolumeService _volumeService;
    private readonly byte[] _masterKey;

    public E2eeFileTests()
    {
        (_sp, _dataRoot) = TestHelper.BuildTestServices();
        _volumeService = _sp.GetRequiredService<VolumeService>();
        _masterKey = RandomNumberGenerator.GetBytes(32);
    }

    private E2eeFileService GetE2eeFileService()
    {
        using var scope = _sp.CreateAsyncScope();
        var opt = _sp.GetRequiredService<IOptions<CistaNasOptions>>();
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();
        return new E2eeFileService(_volumeService, storage, chunkStore, opt);
    }

    [Fact]
    public async Task StagedUpload_IsHiddenUntilFinalize_AndSurvivesRestartOfService()
    {
        string vol = await MountE2eeAsync("staged-upload");
        var service = GetE2eeFileService();
        byte[] cipher = RandomNumberGenerator.GetBytes(64);
        var entry = await service.CreateFileAsync(vol, new E2eeCreateFileRequest("encrypted", cipher.Length, 1, StagedUpload: true), "testuser");
        Assert.True((await service.VerifyIntegrityAsync(vol)).IsHealthy);
        await service.UploadChunkAsync(vol, entry.FileId, 0, new MemoryStream(cipher), cipher.Length);

        Assert.Empty((await GetE2eeFileService().ListFilesAsync(vol)).Files);
        await Assert.ThrowsAsync<FileServiceException>(() => service.DownloadChunkAsync(vol, entry.FileId, 0));
        await GetE2eeFileService().FinalizeFileAsync(vol, entry.FileId, new E2eeFinalizeFileRequest(cipher.Length, 1));
        Assert.Single((await service.ListFilesAsync(vol)).Files);
        var (stream, length, _, _) = await service.DownloadChunkAsync(vol, entry.FileId, 0);
        using (stream)
        {
            byte[] result = new byte[length];
            await stream.ReadExactlyAsync(result);
            Assert.Equal(cipher, result);
        }
    }

    [Fact]
    public async Task QuotaReclaimsExpiredStagingButKeepsLiveUploadsAndCommittedFiles()
    {
        const string username = "testuser";
        string volume = await MountE2eeAsync("staged-quota");
        var service = GetE2eeFileService();
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var leases = new E2eeWriteLeaseService(storage);
        _volumeService.GetMountedKeys(volume).Header.UserQuotas[username] = 1024;

        byte[] committedCipher = RandomNumberGenerator.GetBytes(64);
        var committed = await service.CreateFileAsync(volume, new("committed", committedCipher.Length, 1), username);
        using (var source = new MemoryStream(committedCipher))
            await service.UploadChunkAsync(volume, committed.FileId, 0, source, committedCipher.Length);

        string pendingId = Guid.NewGuid().ToString("N");
        var lease = await leases.AcquireAsync(volume, pendingId);
        var interrupted = await service.CreateFileAsync(volume,
            new("interrupted", E2eeCrypto.ComputeEncryptedLength(768, 1024), 1, StagedUpload: true),
            username, preallocatedFileId: pendingId);

        string path = $"{volume}/catalog-e2ee.json";
        var persisted = JsonNode.Parse((await storage.ReadAsync(path))!)!;
        persisted["Files"]![interrupted.FileId]!["CreatedAt"] = DateTimeOffset.UtcNow.AddHours(-1);
        using (var aged = new MemoryStream(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(persisted)))
            await storage.WriteAtomicAsync(path, aged);

        var request = new E2eeCreateFileRequest("retry", E2eeCrypto.ComputeEncryptedLength(512, 1024), 1, StagedUpload: true);
        await Assert.ThrowsAsync<FileServiceException>(() => GetE2eeFileService().CreateFileAsync(volume, request, username));
        Assert.True(await service.ExistsAsync(volume, interrupted.FileId));

        await leases.ReleaseAsync(volume, pendingId, lease.Token);
        await GetE2eeFileService().CreateFileAsync(volume, request, username);
        Assert.False(await service.ExistsAsync(volume, interrupted.FileId));
        Assert.Equal(committed.FileId, Assert.Single((await service.ListFilesAsync(volume)).Files).FileId);
        var (stream, length, _, _) = await service.DownloadChunkAsync(volume, committed.FileId, 0);
        using (stream)
        {
            byte[] data = new byte[length];
            await stream.ReadExactlyAsync(data);
            Assert.Equal(committedCipher, data);
        }
    }

    [Fact]
    public async Task CreateFile_ReturnsEntryWithFileId()
    {
        string vol = await MountE2eeAsync("test-create");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol, new E2eeCreateFileRequest("enc-name-abc", 2048, 2), "testuser");

        Assert.False(string.IsNullOrEmpty(entry.FileId));
        Assert.Equal("enc-name-abc", entry.EncryptedName);
        Assert.Equal(2048, entry.EncryptedLength);
        Assert.Equal(2, entry.ChunkCount);
    }

    [Fact]
    public async Task DirectoryCatalog_SupportsEmptyFoldersMoveAndRevisionConflicts()
    {
        string vol = await MountE2eeAsync("directory-catalog");
        var service = GetE2eeFileService();
        var root = await service.ListEntriesAsync(vol);
        string parentId = Guid.NewGuid().ToString("N");
        var parent = await service.CreateDirectoryAsync(vol,
            new E2eeCreateDirectoryRequest(
                E2eeCrypto.EncryptFilename("親フォルダ", _masterKey), parentId, null, root.Revision),
            "testuser");
        Assert.Equal(parentId, parent.DirectoryId);

        var withParent = await service.ListEntriesAsync(vol);
        string childId = Guid.NewGuid().ToString("N");
        var child = await service.CreateDirectoryAsync(vol,
            new E2eeCreateDirectoryRequest(
                E2eeCrypto.EncryptFilename("子フォルダ", _masterKey), childId, parentId, withParent.Revision),
            "testuser");
        Assert.Equal(parentId, child.ParentDirectoryId);

        var nonEmpty = await service.ListEntriesAsync(vol);
        await Assert.ThrowsAsync<FileServiceException>(() => service.DeleteDirectoryAsync(
            vol, parentId, expectedRevision: nonEmpty.Revision));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => service.CreateDirectoryAsync(vol,
            new E2eeCreateDirectoryRequest(E2eeCrypto.EncryptFilename("stale", _masterKey),
                Guid.NewGuid().ToString("N"), null, withParent.Revision), "testuser"));

        var beforeMove = await service.ListEntriesAsync(vol);
        await service.MoveEntryAsync(vol, new E2eeMoveEntryRequest(
            "directory", childId, E2eeCrypto.EncryptFilename("移動済み", _masterKey), null, beforeMove.Revision));

        var afterMove = await service.ListEntriesAsync(vol);
        Assert.Equal(2, afterMove.Directories.Count);
        Assert.Null(afterMove.Directories.Single(x => x.DirectoryId == childId).ParentDirectoryId);
        await service.DeleteDirectoryAsync(vol, parentId, afterMove.Revision);
        var beforeChildDelete = await service.ListEntriesAsync(vol);
        await service.DeleteDirectoryAsync(vol, childId, beforeChildDelete.Revision);
        Assert.Empty((await service.ListEntriesAsync(vol)).Directories);
    }

    [Fact]
    public async Task UploadAndDownloadChunk_Roundtrip()
    {
        string vol = await MountE2eeAsync("test-io");
        const int chunkSize = 4096;

        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc-file", chunkSize * 2 + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead * 2, 2), "testuser");

        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(_masterKey, fileSalt);
        byte[] plain0 = RandomNumberGenerator.GetBytes(chunkSize);
        byte[] plain1 = RandomNumberGenerator.GetBytes(1000);

        byte[] encChunk0 = E2eeCrypto.EncryptChunk(plain0, fileKey, 0, fileSalt, isFirstChunk: true);
        byte[] encChunk1 = E2eeCrypto.EncryptChunk(plain1, fileKey, 1, fileSalt, isFirstChunk: false);

        using (var ms0 = new MemoryStream(encChunk0))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, ms0, encChunk0.Length);
        using (var ms1 = new MemoryStream(encChunk1))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 1, ms1, encChunk1.Length);

        var (stream0, len0, _, _) = await e2eeFs.DownloadChunkAsync(vol, entry.FileId, 0);
        byte[] dl0 = new byte[len0];
        using (stream0) await stream0.ReadExactlyAsync(dl0);
        Assert.Equal(encChunk0, dl0);

        var (stream1, len1, _, _) = await e2eeFs.DownloadChunkAsync(vol, entry.FileId, 1);
        byte[] dl1 = new byte[len1];
        using (stream1) await stream1.ReadExactlyAsync(dl1);
        Assert.Equal(encChunk1, dl1);

        byte[] dec0 = E2eeCrypto.DecryptChunk(dl0, fileKey, 0, out var salt0);
        Assert.Equal(fileSalt, salt0);
        Assert.Equal(plain0, dec0);

        // チャンク1の復号にはfileSaltが必要
        byte[] dec1 = E2eeCrypto.DecryptChunk(dl1, fileKey, 1, salt0);
        Assert.Equal(plain1, dec1);
    }

    /// <summary>replace モードで同じ chunkIndex を上書きするたびに revision が +1 される（暗号文世代を AAD に bind）。
    /// チャンクモードの replace はファイル単位の可視化（staged visibility）で、確定前は可視カタログが
    /// 不変（旧世代のObjectId のまま）であり、FinalizeFileAsync の一括昇格で初めて ObjectId が
    /// 入れ替わり旧世代が削除されることを検証する。</summary>
    [Fact]
    public async Task UploadChunk_ReplaceMode_IncrementsRevision()
    {
        string vol = await MountE2eeAsync("test-replace");
        const int chunkSize = 4096;
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc-replace", chunkSize + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead, 1), "testuser");

        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(_masterKey, fileSalt);
        byte[] plain = RandomNumberGenerator.GetBytes(chunkSize);

        // 初回（replace=false）→ revision=0
        byte[] enc0 = E2eeCrypto.EncryptChunk(plain, fileKey, 0, fileSalt, isFirstChunk: true);
        using (var ms = new MemoryStream(enc0))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, ms, enc0.Length, replace: false);
        string firstObjectId = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).ChunkObjectIds[0];
        var (_, rev0) = await e2eeFs.GetChunkHashAsync(vol, entry.FileId, 0);
        Assert.Equal(0, rev0);

        // 差分上書き（replace=true）→ revision=1（未確定 = pending に退避）
        byte[] enc1 = E2eeCrypto.EncryptChunk(plain, fileKey, 0, fileSalt, isFirstChunk: true, revision: 1);
        using (var ms1 = new MemoryStream(enc1))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, ms1, enc1.Length, replace: true);
        var (hash1, rev1) = await e2eeFs.GetChunkHashAsync(vol, entry.FileId, 0);
        Assert.Equal(1, rev1);
        Assert.NotNull(hash1);

        // 確定前は可視カタログが不変 — 読み手は revision=0 の旧世代を見続ける
        string stagedObjectId = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).ChunkObjectIds[0];
        Assert.Equal(firstObjectId, stagedObjectId);
        // 注意: DownloadChunkAsync は read lock を保持した GateReadStream を返すため、
        // 破棄せずに FinalizeFileAsync（write lock 取得）へ進むと永久ブロックする
        var (visibleStream, _, visibleRev, _) = await e2eeFs.DownloadChunkAsync(vol, entry.FileId, 0);
        using (visibleStream) { }
        Assert.Equal(0, visibleRev);

        // FinalizeFileAsync で一括昇格 → ObjectId が入れ替わり、旧世代は削除される
        await e2eeFs.FinalizeFileAsync(vol, entry.FileId, new E2eeFinalizeFileRequest(enc0.Length, 1));
        string secondObjectId = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).ChunkObjectIds[0];
        Assert.NotEqual(firstObjectId, secondObjectId);
        Assert.Empty(await _sp.GetRequiredService<IChunkStore>().ListChunksAsync(vol, firstObjectId));
        var (promotedStream, _, promotedRev, _) = await e2eeFs.DownloadChunkAsync(vol, entry.FileId, 0);
        using (promotedStream) { }
        Assert.Equal(1, promotedRev);

        // さらに上書き（replace=true）→ revision=2（同様に昇格で反映）
        byte[] enc2 = E2eeCrypto.EncryptChunk(plain, fileKey, 0, fileSalt, isFirstChunk: true, revision: 2);
        using (var ms2 = new MemoryStream(enc2))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, ms2, enc2.Length, replace: true);
        var (_, rev2) = await e2eeFs.GetChunkHashAsync(vol, entry.FileId, 0);
        Assert.Equal(2, rev2);
        await e2eeFs.FinalizeFileAsync(vol, entry.FileId, new E2eeFinalizeFileRequest(enc0.Length, 1));
        string thirdObjectId = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).ChunkObjectIds[0];
        Assert.NotEqual(secondObjectId, thirdObjectId);
    }

    [Fact]
    public async Task UploadChunk_CatalogFailure_DoesNotPublishOrphanGeneration()
    {
        string vol = await MountE2eeAsync("test-cow-failure");
        var normalService = GetE2eeFileService();
        var entry = await normalService.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc-failure", 100, 1), "testuser");
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();
        var failingStorage = new FailCatalogWriteStorage(storage) { FailCatalogWrites = true };
        var failingService = new E2eeFileService(_volumeService, failingStorage, chunkStore,
            _sp.GetRequiredService<IOptions<CistaNasOptions>>());

        using var content = new MemoryStream(RandomNumberGenerator.GetBytes(100));
        await Assert.ThrowsAsync<IOException>(() =>
            failingService.UploadChunkAsync(vol, entry.FileId, 0, content, 100));

        var unchanged = Assert.Single((await normalService.ListFilesAsync(vol)).Files);
        Assert.Empty(unchanged.ChunkSizes);
        Assert.Empty(await storage.ListAsync($"{vol}/chunks/{entry.FileId}/versions/"));
    }

    [Fact]
    public async Task UploadChunk_CatalogResponseLoss_PreservesPublishedGeneration()
    {
        string vol = await MountE2eeAsync("test-cow-response-loss");
        var normalService = GetE2eeFileService();
        var entry = await normalService.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc-response-loss", 100, 1), "testuser");
        var storage = _sp.GetRequiredService<IStorageProvider>();
        var chunkStore = _sp.GetRequiredService<IChunkStore>();
        var failingStorage = new FailCatalogWriteStorage(storage)
        {
            ThrowAfterCatalogWrite = true,
        };
        var failingService = new E2eeFileService(_volumeService, failingStorage, chunkStore,
            _sp.GetRequiredService<IOptions<CistaNasOptions>>());
        byte[] content = RandomNumberGenerator.GetBytes(100);

        await Assert.ThrowsAsync<IOException>(() => failingService.UploadChunkAsync(
            vol, entry.FileId, 0, new MemoryStream(content), content.Length));

        var published = Assert.Single((await normalService.ListFilesAsync(vol)).Files);
        Assert.Equal(content.Length, published.ChunkSizes[0]);
        var (stream, length, _, _) = await normalService.DownloadChunkAsync(vol, entry.FileId, 0);
        using (stream)
        {
            byte[] actual = new byte[length];
            await stream.ReadExactlyAsync(actual);
            Assert.Equal(content, actual);
        }
    }

    [Fact]
    public async Task ListFiles_ReturnsCreatedFiles()
    {
        string vol = await MountE2eeAsync("test-list");
        var e2eeFs = GetE2eeFileService();
        await e2eeFs.CreateFileAsync(vol, new E2eeCreateFileRequest("enc-a", 100, 1), "testuser");
        await e2eeFs.CreateFileAsync(vol, new E2eeCreateFileRequest("enc-b", 200, 1), "testuser");

        var result = await e2eeFs.ListFilesAsync(vol);
        Assert.Equal(2, result.Files.Count);
        Assert.Contains(result.Files, f => f.EncryptedName == "enc-a");
        Assert.Contains(result.Files, f => f.EncryptedName == "enc-b");
    }

    [Fact]
    public async Task IntegrityAudit_DetectsCiphertextTampering_AndRepairClearsState()
    {
        string vol = await MountE2eeAsync("test-integrity-audit");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc", 100, 1), "testuser");
        byte[] content = RandomNumberGenerator.GetBytes(100);
        await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0,
            new MemoryStream(content), content.Length);

        var storedEntry = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files);
        string objectId = storedEntry.ChunkObjectIds[0];
        string path = $"{vol}/chunks/{objectId}/00000";
        byte[] stored = (await _sp.GetRequiredService<IStorageProvider>().ReadAsync(path))!;
        stored[0] ^= 0xFF;
        await _sp.GetRequiredService<IStorageProvider>().WriteAsync(path, new MemoryStream(stored));

        var damaged = await e2eeFs.VerifyIntegrityAsync(vol);
        Assert.False(damaged.IsHealthy);
        Assert.Equal(entry.FileId, Assert.Single(damaged.Issues).FileId);
        Assert.True(Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).NeedsRepair);
        await Assert.ThrowsAsync<FileServiceException>(() =>
            e2eeFs.DownloadChunkAsync(vol, entry.FileId, 0));

        byte[] original = (await _sp.GetRequiredService<IStorageProvider>().ReadAsync(path))!;
        original[0] ^= 0xFF;
        await _sp.GetRequiredService<IStorageProvider>().WriteAsync(path, new MemoryStream(original));
        var repaired = await e2eeFs.RepairAsync(vol, entry.FileId);

        Assert.True(repaired.IsHealthy);
        Assert.False(Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).NeedsRepair);
    }

    [Fact]
    public async Task IntegrityAudit_BackfillsMissingLegacyCiphertextHashes()
    {
        string vol = await MountE2eeAsync("test-integrity-legacy-hash");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc", 100, 1), "testuser");
        byte[] content = RandomNumberGenerator.GetBytes(100);
        await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0,
            new MemoryStream(content), content.Length);

        var storage = _sp.GetRequiredService<IStorageProvider>();
        var catalog = JsonNode.Parse((await storage.ReadAsync($"{vol}/catalog-e2ee.json"))!)!;
        catalog["Files"]![entry.FileId]!.AsObject().Remove("ChunkHashes");
        using var rewritten = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(catalog.ToJsonString()));
        await storage.WriteAtomicAsync($"{vol}/catalog-e2ee.json", rewritten);

        var report = await e2eeFs.VerifyIntegrityAsync(vol);
        Assert.True(report.IsHealthy);
        var restored = JsonNode.Parse((await storage.ReadAsync($"{vol}/catalog-e2ee.json"))!)!;
        Assert.False(string.IsNullOrWhiteSpace(
            restored["Files"]![entry.FileId]!["ChunkHashes"]![0]!.GetValue<string>()));
    }

    [Fact]
    public async Task IntegrityAuditChecksUnmountedE2eeVolume()
    {
        string vol = await MountE2eeAsync("test-integrity-unmounted");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc", 100, 1), "testuser");
        byte[] chunk = Enumerable.Range(0, 100).Select(i => (byte)i).ToArray();
        await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0,
            new MemoryStream(chunk), chunk.Length);

        var storage = _sp.GetRequiredService<IStorageProvider>();
        string objectId = Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files).ChunkObjectIds[0];
        await storage.WriteAsync($"{vol}/chunks/{objectId}/00000",
            new MemoryStream(Enumerable.Repeat((byte)0xA5, chunk.Length).ToArray()));
        await _volumeService.LockAsync(vol, "testuser");

        var audit = new VolumeIntegrityAuditService(
            _volumeService,
            _sp.GetRequiredService<IServiceScopeFactory>(),
            _sp.GetRequiredService<IOptions<CistaNasOptions>>(),
            _sp.GetRequiredService<ILogger<VolumeIntegrityAuditService>>());
        await audit.RunOnceAsync();

        var catalog = JsonNode.Parse((await storage.ReadAsync($"{vol}/catalog-e2ee.json"))!)!;
        Assert.True(catalog["Files"]![entry.FileId]!["NeedsRepair"]!.GetValue<bool>());
    }

    [Fact]
    public async Task DeleteFile_RemovesFromCatalog()
    {
        string vol = await MountE2eeAsync("test-delete");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol, new E2eeCreateFileRequest("to-delete", 100, 1), "testuser");

        Assert.Single((await e2eeFs.ListFilesAsync(vol)).Files);
        await e2eeFs.DeleteFileAsync(vol, entry.FileId);
        Assert.Empty((await e2eeFs.ListFilesAsync(vol)).Files);
    }

    [Fact]
    public async Task FinalizeFile_UpdatesLength()
    {
        string vol = await MountE2eeAsync("test-finalize");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol, new E2eeCreateFileRequest("enc", 1500, 1), "testuser");
        using (var content = new MemoryStream(new byte[1500]))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, content, 1500);

        await e2eeFs.FinalizeFileAsync(vol, entry.FileId, new E2eeFinalizeFileRequest(1500));

        var list = await e2eeFs.ListFilesAsync(vol);
        Assert.Single(list.Files);
        Assert.Equal(1500, list.Files[0].EncryptedLength);
    }

    [Fact]
    public async Task FinalizeFile_RejectsLengthDifferentFromStoredChunks()
    {
        string vol = await MountE2eeAsync("test-finalize-mismatch");
        var e2eeFs = GetE2eeFileService();
        var entry = await e2eeFs.CreateFileAsync(vol,
            new E2eeCreateFileRequest("enc", 100, 1), "testuser");
        using (var content = new MemoryStream(new byte[100]))
            await e2eeFs.UploadChunkAsync(vol, entry.FileId, 0, content, 100);

        await Assert.ThrowsAsync<FileServiceException>(() => e2eeFs.FinalizeFileAsync(
            vol, entry.FileId, new E2eeFinalizeFileRequest(32)));
    }

    [Fact]
    public async Task DeleteFile_NonExistent_Throws()
    {
        string vol = await MountE2eeAsync("test-del-missing");
        var e2eeFs = GetE2eeFileService();
        await Assert.ThrowsAsync<FileServiceException>(() =>
            e2eeFs.DeleteFileAsync(vol, "nonexistent-id"));
    }

    [Fact]
    public async Task DeletingFile_DoesNotWaitForOtherVolumeWithSameFileId()
    {
        string first = await MountE2eeAsync("gate-first");
        string second = await MountE2eeAsync("gate-second");
        string sharedId = Guid.NewGuid().ToString("N");
        var service = GetE2eeFileService();
        foreach (string vol in new[] { first, second })
        {
            await service.CreateFileAsync(vol, new E2eeCreateFileRequest("enc", 100, 1), "testuser", preallocatedFileId: sharedId);
            await service.UploadChunkAsync(vol, sharedId, 0, new MemoryStream(new byte[100]), 100);
        }
        var (held, _, _, _) = await service.DownloadChunkAsync(second, sharedId, 0);
        using (held)
        using (var stop = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
        {
            await service.DeleteFileAsync(first, sharedId, stop.Token);
            byte[] bytes = new byte[100];
            await held.ReadExactlyAsync(bytes);
            Assert.Single((await service.ListFilesAsync(second)).Files);
        }
    }

    private async Task<string> MountE2eeAsync(string name)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek("testuser", "testpass", salt, 1000);
        var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(_masterKey, kek);

        await _volumeService.CreateE2eeAsync(name, "testuser", new VolumeHeader.UserWrappedKey
        {
            Kdf = new() { Algorithm = "pbkdf2-sha256", Iterations = 1000, Salt = salt },
            WrappedMasterKey = new()
            {
                Algorithm = "aes-256-gcm",
                Nonce = nonce,
                Ciphertext = ct,
                Tag = tag,
            },
        });

        return name;
    }

    private sealed class FailCatalogWriteStorage(IStorageProvider inner) : IStorageProvider
    {
        public bool FailCatalogWrites { get; set; }
        public bool ThrowAfterCatalogWrite { get; set; }
        public Task<byte[]?> ReadAsync(string path, CancellationToken ct = default) => inner.ReadAsync(path, ct);
        public Task WriteAsync(string path, Stream data, CancellationToken ct = default) => inner.WriteAsync(path, data, ct);
        public async Task WriteAtomicAsync(string path, Stream data, CancellationToken ct = default)
        {
            if (FailCatalogWrites && path.EndsWith("/catalog-e2ee.json", StringComparison.Ordinal))
                throw new IOException("simulated catalog write failure");

            await inner.WriteAtomicAsync(path, data, ct);
            if (ThrowAfterCatalogWrite && path.EndsWith("/catalog-e2ee.json", StringComparison.Ordinal))
                throw new IOException("simulated catalog response loss");
        }
        public Task DeleteAsync(string path, CancellationToken ct = default) => inner.DeleteAsync(path, ct);
        public Task<bool> ExistsAsync(string path, CancellationToken ct = default) => inner.ExistsAsync(path, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default) => inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string lockPath, CancellationToken ct = default) => inner.AcquireLockAsync(lockPath, ct);
        public void RemoveLock(string lockPath) => inner.RemoveLock(lockPath);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var v in await _volumeService.ListAllAsync())
        {
            try
            {
                var header = await _volumeService.GetVolumeHeaderAsync(v.Name);
                await _volumeService.LockAsync(v.Name, header.OwnerUser);
            }
            catch (Exception) { }
        }
        try { if (Directory.Exists(_dataRoot)) Directory.Delete(_dataRoot, recursive: true); } catch (Exception) { }
    }
}
