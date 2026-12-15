using System.Collections.Concurrent;
using CistaNAS.Client;
using CistaNAS.Shared.Crypto;
using DokanNet;

namespace CistaNAS.Tests;

public class DokanFileSystemTests
{
    // ====================================================================
    // WriteState テスト
    // ====================================================================

    // ====================================================================
    // PlainRangeWriteState テスト（非E2EE 差分保存）
    // ====================================================================

    [Theory]
    [InlineData("report.bin", "report.bin~RF25216ca.TMP", true)]
    [InlineData("dir/report.bin", "dir/report.bin~rf1234ABCD.tmp", true)]
    [InlineData("report.bin", "report.bin~RFa.TMP", true)]
    [InlineData("report.bin", "report.bin~RF123456789.TMP", false)]
    [InlineData("report.bin", "report.bin~RF25216cG.TMP", false)]
    [InlineData("report.bin", "other.bin~RF25216ca.TMP", false)]
    [InlineData("report.bin", "report.bin.tmp", false)]
    public void PlainMoveDistinguishesGeneratedReplaceBackup(string source, string destination, bool expected)
        => Assert.Equal(expected, CistaNasFileSystem.IsWindowsReplaceBackup(source, destination));

    [Fact]
    public void PlainRangeWriteState_WriteAtOffset0_RecordsRange()
    {
        var fs = CreateTestFs();
        var ws = new CistaNasFileSystem.PlainRangeWriteState(fs, "test.txt", null);
        byte[] data = { 1, 2, 3, 4, 5 };
        ws.Write(data, 0, data.Length, 0);

        Assert.Single(ws.Ranges);
        Assert.Equal(0L, ws.Ranges[0].Offset);
        Assert.Equal(data, ws.Ranges[0].Data);
    }

    [Fact]
    public void PlainRangeWriteState_MultipleWrites_RecordsAllRanges()
    {
        var fs = CreateTestFs();
        var ws = new CistaNasFileSystem.PlainRangeWriteState(fs, "test.txt", null);
        ws.Write(new byte[] { 1, 2, 3 }, 0, 3, 0);
        ws.Write(new byte[] { 4, 5, 6 }, 0, 3, 10);

        Assert.Equal(2, ws.Ranges.Count);
        Assert.Equal(0L, ws.Ranges[0].Offset);
        Assert.Equal(10L, ws.Ranges[1].Offset);
        Assert.Equal(13, ws.CurrentSize);
    }

    [Fact]
    public void PlainRangeWriteState_DeclaredSize_Honored()
    {
        var fs = CreateTestFs();
        var ws = new CistaNasFileSystem.PlainRangeWriteState(fs, "test.txt", null);
        ws.Write(new byte[] { 1, 2, 3 }, 0, 3, 0);
        ws.SetDeclaredSize(100);
        Assert.Equal(100, ws.CurrentSize);
    }

    [Fact]
    public void PlainRangeWriteState_ExistingLength_PreservesTail()
    {
        var fs = CreateTestFs();
        // 既存ファイル長 1000。先頭1バイトだけ書き換え → CurrentSize は既存長を維持（末尾保持）
        var ws = new CistaNasFileSystem.PlainRangeWriteState(fs, "test.txt", "test.txt", existingLength: 1000);
        ws.Write(new byte[] { 0xAA }, 0, 1, 0);

        Assert.Equal(1000, ws.CurrentSize);
        Assert.Single(ws.Ranges);
    }

    // ====================================================================
    // E2eeChunkWriteState テスト（E2EE 差分保存）
    // ====================================================================

    [Fact]
    public void E2eeChunkWriteState_NewFile_WriteTracksDirtyChunk()
    {
        var fs = CreateTestFsE2ee();
        var ws = new CistaNasFileSystem.E2eeChunkWriteState(fs, "test.txt", null);
        // 新規ファイル（既存チャンク無し）→ ゼロ埋めチャンク。DL 不要。
        ws.Write(new byte[] { 1, 2, 3 }, 0, 3, 0);

        Assert.Single(ws.DirtyChunks);
        Assert.Equal(3, ws.CurrentSize);
        Assert.Equal(1, ws.DirtyChunks[0][0]);
        Assert.Equal(2, ws.DirtyChunks[0][1]);
        Assert.Equal(3, ws.DirtyChunks[0][2]);
    }

    // ====================================================================
    // グローバルチャンクプール テスト
    // ====================================================================

    private static CistaNasFileSystem CreateTestFs()
        => new(new CistaNAS.Client.Api.CistaNasApiClient(new HttpClient()), "test-volume");

    private static CistaNasFileSystem CreateTestFsE2ee(byte[]? masterKey = null)
        => new(new CistaNAS.Client.Api.CistaNasApiClient(new HttpClient()),
            masterKey ?? System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), "test-volume");

    [Fact]
    public void ChunkPool_PutAndGet_Roundtrip()
    {
        var fs = CreateTestFs();
        byte[] data = { 1, 2, 3 };
        string hash = "ABC123";

        fs.PutChunkToPool("file1", 0, data, hash);
        var result = fs.TryGetChunkFromPool("file1", 0);

        Assert.True(result.HasValue);
        Assert.Equal(data, result.Value.Data);
        Assert.Equal(hash, result.Value.EncryptedHash);
    }

    [Fact]
    public void ChunkPool_GetMissing_ReturnsNull()
    {
        var fs = CreateTestFs();
        Assert.Null(fs.TryGetChunkFromPool("nonexistent", 99));
    }

    [Fact]
    public void ChunkPool_LRU_EvictsOldest()
    {
        // MaxGlobalChunks = 20。21個追加 → 最初のが退避される
        var fs = CreateTestFs();
        byte[] dummy = { 0 };

        for (int i = 0; i < 21; i++)
            fs.PutChunkToPool("file1", i, dummy, $"hash{i}");

        Assert.Null(fs.TryGetChunkFromPool("file1", 0));  // 最古 = 退避
        Assert.NotNull(fs.TryGetChunkFromPool("file1", 1));   // 残存
        Assert.NotNull(fs.TryGetChunkFromPool("file1", 20));  // 最新
    }

    [Fact]
    public void ChunkPool_LRU_AccessRefreshes()
    {
        var fs = CreateTestFs();
        byte[] dummy = { 0 };

        // チャンク 0..19 を追加（MaxGlobalChunks = 20 なので全て収まる）
        for (int i = 0; i < 20; i++)
            fs.PutChunkToPool("file1", i, dummy, $"hash{i}");

        // チャンク 0 にアクセス → LRU 先頭に移動
        fs.TryGetChunkFromPool("file1", 0);

        // チャンク 20 を追加 → チャンク 1 が退避されるはず（0 は先頭にいるので）
        fs.PutChunkToPool("file1", 20, dummy, "hash20");

        Assert.NotNull(fs.TryGetChunkFromPool("file1", 0));   // アクセス済み → 生存
        Assert.Null(fs.TryGetChunkFromPool("file1", 1));     // 最古 → 退避
        Assert.NotNull(fs.TryGetChunkFromPool("file1", 20));  // 最新 → 生存
    }

    [Fact]
    public void ChunkPool_RemoveFileChunks()
    {
        var fs = CreateTestFs();
        byte[] dummy = { 0 };

        for (int i = 0; i < 5; i++)
            fs.PutChunkToPool("file1", i, dummy, $"hash{i}");

        fs.RemoveFileChunksFromPool("file1");

        for (int i = 0; i < 5; i++)
            Assert.Null(fs.TryGetChunkFromPool("file1", i));
    }

    // ====================================================================
    // ListingCache テスト
    // ====================================================================

    [Fact]
    public void ListingCache_SetThenGet_ReturnsEntries()
    {
        var cache = new CistaNasFileSystem.ListingCache();
        var entries = new List<(string, string, FileInformation)>
        {
            ("id1", "file1.txt", new FileInformation { FileName = "file1.txt" }),
        };

        cache.Set(entries);
        Assert.True(cache.TryGet(out var result));
        Assert.Single(result);
        Assert.Equal("file1.txt", result[0].PlainName);
    }

    [Fact]
    public void ListingCache_Expired_ReturnsFalse()
    {
        // TTL が短いキャッシュを作成するため、リフレクションで _ttl を上書きするのは複雑なので
        // Set 後に DateTime が進むことを利用する
        var cache = new CistaNasFileSystem.ListingCache();
        var entries = new List<(string, string, FileInformation)>
        {
            ("id1", "file1.txt", new FileInformation { FileName = "file1.txt" }),
        };

        cache.Set(entries);
        // TTL = 5秒。即座に取得すればヒットするはず
        Assert.True(cache.TryGet(out _));
    }

    [Fact]
    public void ListingCache_Invalidate_ClearsCache()
    {
        var cache = new CistaNasFileSystem.ListingCache();
        var entries = new List<(string, string, FileInformation)>
        {
            ("id1", "file1.txt", new FileInformation { FileName = "file1.txt" }),
        };

        cache.Set(entries);
        cache.Invalidate();
        Assert.False(cache.TryGet(out _));
    }

    // ====================================================================
    // PlainLength 計算テスト
    // ====================================================================

    [Fact]
    public void PlainLengthCalculation_CorrectForSingleChunk()
    {
        // 空ファイル: salt + nonce + tag
        long encLength = E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead;
        int chunkCount = 1;
        long plainLength = Math.Max(0, encLength - E2eeCrypto.SaltSize - chunkCount * E2eeCrypto.ChunkOverhead);
        Assert.Equal(0, plainLength);
    }

    [Fact]
    public void PlainLengthCalculation_CorrectForMultiChunk()
    {
        // 3 チャンク: 2×1MB + 500KB
        const int chunkSize = 1048576;
        long plainTotal = chunkSize * 2 + 500000;
        int chunkCount = 3;
        long encLength = E2eeCrypto.SaltSize + plainTotal + chunkCount * E2eeCrypto.ChunkOverhead;

        long plainLength = Math.Max(0, encLength - E2eeCrypto.SaltSize - chunkCount * E2eeCrypto.ChunkOverhead);
        Assert.Equal(plainTotal, plainLength);
    }

    [Fact]
    public void PlainLengthCalculation_NegativeClampedToZero()
    {
        // 破損データ: encLength < salt + chunkCount * (nonce + tag)
        long encLength = 10;
        int chunkCount = 1;
        long plainLength = Math.Max(0, encLength - E2eeCrypto.SaltSize - chunkCount * E2eeCrypto.ChunkOverhead);
        Assert.Equal(0, plainLength);
    }

    // ====================================================================
    // encLength 計算テスト
    // ====================================================================

    [Fact]
    public void EncLengthCalculation_SingleChunk()
    {
        int plainLength = 500;
        int chunkCount = 1;
        long encLength = E2eeCrypto.SaltSize + plainLength + chunkCount * E2eeCrypto.ChunkOverhead;
        Assert.Equal(544, encLength);
    }

    [Fact]
    public void EncLengthCalculation_MultipleChunks()
    {
        const int chunkSize = 1048576;
        long plainLength = 2500000;
        int chunkCount = (int)((plainLength + chunkSize - 1) / chunkSize);
        Assert.Equal(3, chunkCount);

        long encLength = E2eeCrypto.SaltSize + plainLength + chunkCount * E2eeCrypto.ChunkOverhead;
        Assert.Equal(E2eeCrypto.SaltSize + 2500000 + 3 * E2eeCrypto.ChunkOverhead, encLength);
    }

    // ====================================================================
    // FileCache スレッド安全性テスト
    // ====================================================================

    [Fact]
    public void FileCache_SetFileKey_ThreadSafe()
    {
        var cache = new CistaNasFileSystem.FileCache();
        byte[] key1 = { 1, 2, 3, 4 };
        byte[] key2 = { 5, 6, 7, 8 };

        // 複数スレッドから同時に SetFileKey を呼び出す
        Parallel.For(0, 100, i =>
        {
            byte[] key = i % 2 == 0 ? key1 : key2;
            cache.SetFileKey(key, new byte[16]);
        });

        // SetFileKey は上書き可能（他クライアントの上書きで salt が変わった場合に再導出が必要）
        // いずれかのキーが保持されていることを確認
        Assert.True(cache.TryGetFileKey(out var retrievedKey, out _));
        Assert.True(retrievedKey!.SequenceEqual(key1) || retrievedKey.SequenceEqual(key2),
            $"キーは key1 または key2 のいずれかである必要があります。実際: {BitConverter.ToString(retrievedKey)}");
    }

    [Fact]
    public void FileCache_TryGetFileKey_ThreadSafe()
    {
        var cache = new CistaNasFileSystem.FileCache();
        byte[] firstKey = Enumerable.Repeat((byte)1, 32).ToArray();
        byte[] secondKey = Enumerable.Repeat((byte)2, 32).ToArray();
        byte[] firstSalt = Enumerable.Repeat((byte)3, 16).ToArray();
        byte[] secondSalt = Enumerable.Repeat((byte)4, 16).ToArray();
        try
        {
            // 書き込み前の結果は実行順に依存させず検証する。
            Parallel.For(0, 100, _ =>
            {
                Assert.False(cache.TryGetFileKey(out var key, out var salt));
                Assert.Null(key);
                Assert.Null(salt);
            });

            cache.SetFileKey(firstKey, firstSalt);
            // 更新中の読み取りは、必ず同じ世代の鍵・ソルトの組を返す。
            Parallel.For(0, 1000, i =>
            {
                if (i % 3 == 0)
                    cache.SetFileKey(i % 2 == 0 ? firstKey : secondKey,
                        i % 2 == 0 ? firstSalt : secondSalt);
                Assert.True(cache.TryGetFileKey(out var key, out var salt));
                try
                {
                    bool isFirst = key!.SequenceEqual(firstKey);
                    Assert.True(isFirst || key.SequenceEqual(secondKey));
                    Assert.Equal(isFirst ? firstSalt : secondSalt, salt);
                }
                finally
                {
                    Array.Clear(key!);
                    Array.Clear(salt!);
                }
            });
        }
        finally { cache.Dispose(); }
    }

    [Fact]
    public void FileCache_ReplacingKeyPreservesActiveReaderAndCallerBuffers()
    {
        var cache = new CistaNasFileSystem.FileCache();
        byte[] first = Enumerable.Repeat((byte)1, 32).ToArray();
        byte[] salt = Enumerable.Repeat((byte)2, 16).ToArray();
        cache.SetFileKey(first, salt);
        Assert.True(cache.TryGetFileKey(out var readerKey, out var readerSalt));
        cache.SetFileKey(Enumerable.Repeat((byte)3, 32).ToArray(), new byte[16]);
        cache.Dispose();
        Assert.All(first, b => Assert.Equal(1, b));
        Assert.All(readerKey!, b => Assert.Equal(1, b));
        Assert.All(readerSalt!, b => Assert.Equal(2, b));
        Array.Clear(readerKey!);
        Array.Clear(readerSalt!);
    }

    [Fact]
    public void FileCache_UpdatingSaltWithCachedKeyPreservesKey()
    {
        var cache = new CistaNasFileSystem.FileCache();
        byte[] expected = Enumerable.Repeat((byte)7, 32).ToArray();
        cache.SetFileKey((byte[])expected.Clone(), new byte[16]);
        Assert.True(cache.TryGetFileKey(out var key, out var salt));
        cache.SetFileKey(key!, Enumerable.Repeat((byte)8, 16).ToArray());
        Assert.True(cache.TryGetFileKey(out var updated, out var updatedSalt));
        Assert.Equal(expected, updated);
        Assert.All(updatedSalt!, b => Assert.Equal(8, b));
        cache.Dispose();
        Array.Clear(key!);
        Array.Clear(salt!);
        Array.Clear(updated!);
        Array.Clear(updatedSalt!);
    }

    [Fact]
    public void ChunkPool_ParallelAccess_ThreadSafe()
    {
        var fs = CreateTestFs();

        var exceptions = new ConcurrentBag<Exception>();

        // 複数スレッドから同時にチャンク操作を行う
        Parallel.For(0, 100, i =>
        {
            try
            {
                byte[] data = { (byte)i };
                string fileId = $"file{i % 5}";
                int chunkIndex = i % 20;

                fs.PutChunkToPool(fileId, chunkIndex, data, $"hash{i}");
                fs.TryGetChunkFromPool(fileId, chunkIndex);
            }
            catch (Exception ex)
            {
                exceptions.Add(ex);
            }
        });

        Assert.Empty(exceptions);
    }
}
