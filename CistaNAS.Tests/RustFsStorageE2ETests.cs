using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Amazon.S3;
using Amazon.S3.Model;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using Xunit;
using Xunit.Abstractions;

namespace CistaNAS.Tests;

/// <summary>
/// RustFS コンテナ（S3 互換ストレージ）を Aspire で検証する E2E テスト。
/// S3 バックエンドでのボリューム・ファイル・E2EE・ストリーミングを検証する。
/// </summary>
[Collection("RustFS")]
public partial class RustFsStorageE2ETests(RustFsFixture fixture, ITestOutputHelper output)
{
    private HttpClient Http => fixture.Http;
    private CistaNasApiClient Api => fixture.Api;
    private string Token => fixture.Token;

    private HttpClient CreateAuthClient()
    {
        var client = CistaNAS.Testing.LocalTestHttpClient.Create(Http.BaseAddress!);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        return client;
    }

    [Fact]
    public async Task V7TransportPersistsOnlyTheInnerChunkAndRejectsStaleCommits()
    {
        string group = $"v7-{Guid.NewGuid():N}";
        await Api.CreateGroupAsync(group);
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, salt, 1000);
        var (nonce, encrypted, tag) = E2eeCrypto.WrapMasterKey(master, kek);
        CryptographicOperations.ZeroMemory(kek);
        var volume = await Api.CreateGroupVolumeAsync(group, nonce, encrypted, tag, salt, 1000, 4096);
        await Api.MountV7GroupAsync(group);
        var (id, lease) = await Api.CreateFileAsync(volume.Name, E2eeCrypto.EncryptFilename("sample", master), 44, 1);
        try
        {
            var before = await Api.ListEntriesAsync(volume.Name);
            var fileSalt = E2eeCrypto.GenerateFileSalt();
            var fileKey = E2eeCrypto.DeriveFileKey(master, fileSalt);
            byte[] inner = E2eeCrypto.EncryptChunk(new byte[12], fileKey, 0, fileSalt, isFirstChunk: true);
            CryptographicOperations.ZeroMemory(fileKey);
            await Api.UploadChunkAsync(volume.Name, id, 0, inner, lease);
            var conflict = await Assert.ThrowsAsync<HttpRequestException>(() =>
                Api.FinalizeV7FileAsync(group, id, inner.Length, lease, before.Revision, 1));
            Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
            var current = await Api.ListEntriesAsync(volume.Name);
            Assert.Empty(current.Files);
            await Api.FinalizeV7FileAsync(group, id, inner.Length, lease, current.Revision, 1);

            using var s3 = new AmazonS3Client(RustFsFixture.AccessKey, RustFsFixture.SecretKey,
                new AmazonS3Config { ServiceURL = fixture.RustFsEndpoint, ForcePathStyle = true });
            var list = await s3.ListObjectsV2Async(new ListObjectsV2Request
            {
                BucketName = RustFsFixture.Bucket, Prefix = $"{volume.Name}/chunks/{id}/"
            });
            var chunk = Assert.Single(list.S3Objects);
            using var obj = await s3.GetObjectAsync(RustFsFixture.Bucket, chunk.Key);
            using var stored = new MemoryStream();
            await obj.ResponseStream.CopyToAsync(stored);
            Assert.Equal(inner, stored.ToArray());
            Assert.Equal(inner, (await Api.DownloadChunkAsync(volume.Name, id, 0)).Data);
            using var auth = CreateAuthClient();
            using var legacy = await auth.GetAsync($"/api/v1/e2ee/{volume.Name}/files");
            Assert.Equal(HttpStatusCode.Gone, legacy.StatusCode);
            var published = await Api.ListEntriesAsync(volume.Name);
            await Api.DeleteV7FileAsync(group, id, lease, published.Revision);
            Assert.Empty((await Api.ListEntriesAsync(volume.Name)).Files);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
            await Api.ReleaseWriteLeaseAsync(volume.Name, id, lease);
        }
    }

    [Fact]
    public async Task S3_01_RustFs_Reachable()
    {
        // RustFS のS3 APIにアクセスして起動を確認
        using var s3 = new AmazonS3Client(RustFsFixture.AccessKey, RustFsFixture.SecretKey, new AmazonS3Config
        {
            RegionEndpoint = Amazon.RegionEndpoint.USEast1,
            ServiceURL = fixture.RustFsEndpoint,
            ForcePathStyle = true,
        });

        var buckets = await s3.ListBucketsAsync();
        Assert.Contains(buckets.Buckets, b => b.BucketName == RustFsFixture.Bucket);

        output.WriteLine($"RustFS 到達確認成功: Endpoint={fixture.RustFsEndpoint}, Bucket={RustFsFixture.Bucket}");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S3_LongOrdinaryNameKeepsChunkIdsIndependent(bool emoji)
    {
        string volume = $"s3-long-name-{Guid.NewGuid():N}";
        string name = emoji ? string.Concat(Enumerable.Repeat("🚀", 63)) + "xyz" : new string('a', 255);
        Assert.Equal(255, System.Text.Encoding.UTF8.GetByteCount(name));
        const string password = "synthetic-s3-volume";
        using var auth = CreateAuthClient();
        var api = new CistaNasApiClient(auth);
        using var creation = await auth.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volume, username = RustFsFixture.Username, password, encrypted = true,
        });
        Assert.Equal(HttpStatusCode.Created, creation.StatusCode);
        byte[] original = new byte[4 * 1024 * 1024 + 7];
        new Random(155).NextBytes(original);
        string path = $"/api/v1/files/{volume}/{Uri.EscapeDataString(name)}";
        using var uploaded = await auth.PostAsync(path, new ByteArrayContent(original));
        uploaded.EnsureSuccessStatusCode();

        using var s3 = new AmazonS3Client(RustFsFixture.AccessKey, RustFsFixture.SecretKey,
            new AmazonS3Config { ServiceURL = fixture.RustFsEndpoint, ForcePathStyle = true });
        async Task<string[]> IdsAsync()
        {
            var listing = await s3.ListObjectsV2Async(new ListObjectsV2Request
            {
                BucketName = RustFsFixture.Bucket, Prefix = $"{volume}/chunks/"
            });
            return listing.S3Objects.Select(o => o.Key.Split('/')[2]).Distinct().ToArray();
        }
        var initial = Assert.Single(await IdsAsync());
        Assert.Matches("^upload-[a-f0-9]{32}$", initial);
        await api.LockVolumeAsync(volume);
        await api.MountVolumeAsync(volume, password);
        Assert.Equal(original, await auth.GetByteArrayAsync(path));

        byte[] update = [41, 42, 43, 44];
        int offset = 4 * 1024 * 1024 - 2;
        var patched = await api.PatchFileRangeAsync(volume, name, offset, update);
        Assert.Equal(name, patched.Name);
        Assert.Equal(original.Length, patched.Length);
        var after = await IdsAsync();
        Assert.Contains(after, id => System.Text.RegularExpressions.Regex.IsMatch(id, "^patch-[a-f0-9]{32}$"));
        Assert.All(after, id => Assert.Matches("^(upload|patch)-[a-f0-9]{32}$", id));
        update.CopyTo(original, offset);
        await api.LockVolumeAsync(volume);
        await api.MountVolumeAsync(volume, password);
        Assert.Equal(original, await auth.GetByteArrayAsync(path));
        await api.LockVolumeAsync(volume);
    }

    [Fact]
    public async Task S3_02_ServerEncryptedVolume_Creation_And_Mount()
    {
        string volName = $"s3-server-{Guid.NewGuid():N}";

        using var authClient = CreateAuthClient();

        // ボリューム作成（サーバー暗号化 = AES-XTS、S3 チャンクモード）。
        // CreateAsync は作成時に自動マウントするため、別途マウント API は呼ばない。
        var createResp = await authClient.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volName,
            username = RustFsFixture.Username,
            password = "s3-vol-pw",
            encrypted = true,
        });
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

        output.WriteLine($"S3 サーバー暗号化ボリューム作成成功: {volName}");
    }

    [Fact]
    public async Task S3_03_File_UploadDownload_Roundtrip()
    {
        string volName = $"s3-file-{Guid.NewGuid():N}";
        using var authClient = CreateAuthClient();

        // ボリューム作成（作成時に自動マウントされる）
        await authClient.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volName, username = RustFsFixture.Username, password = "f", encrypted = false,
        });

        // ファイルアップロード
        byte[] data = RandomNumberGenerator.GetBytes(2048);
        string filePath = "docs/readme.bin";
        using (var uploadContent = new ByteArrayContent(data))
        {
            var uploadResp = await authClient.PostAsync($"/api/v1/files/{volName}/{filePath}", uploadContent);
            Assert.True(uploadResp.IsSuccessStatusCode,
                $"Upload failed: {uploadResp.StatusCode} - {await uploadResp.Content.ReadAsStringAsync()}");
        }

        // ファイルダウンロード
        var downloadResp = await authClient.GetAsync($"/api/v1/files/{volName}/{filePath}");
        Assert.True(downloadResp.IsSuccessStatusCode);
        byte[] downloaded = await downloadResp.Content.ReadAsByteArrayAsync();
        Assert.Equal(data, downloaded);

        output.WriteLine($"S3 ファイルラウンドトリップ成功: {filePath} ({data.Length} bytes)");
    }

    [Fact]
    public async Task S3_04_File_List_And_Delete()
    {
        string volName = $"s3-list-{Guid.NewGuid():N}";
        using var authClient = CreateAuthClient();

        // ボリューム作成（作成時に自動マウントされる）
        await authClient.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volName, username = RustFsFixture.Username, password = "f", encrypted = false,
        });

        // 2ファイルアップロード
        await authClient.PostAsync($"/api/v1/files/{volName}/a.txt", new ByteArrayContent([1, 2, 3]));
        await authClient.PostAsync($"/api/v1/files/{volName}/b.txt", new ByteArrayContent([4, 5, 6]));

        // 一覧取得
        var listResp = await authClient.GetAsync($"/api/v1/files/{volName}/");
        Assert.True(listResp.IsSuccessStatusCode);
        var listJson = await listResp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        int fileCount = listJson.GetProperty("files").GetArrayLength();
        Assert.True(fileCount >= 2, $"Expected >=2 files, got {fileCount}");

        // 削除
        var delResp = await authClient.DeleteAsync($"/api/v1/files/{volName}/a.txt");
        Assert.True(delResp.IsSuccessStatusCode);

        output.WriteLine($"S3 ファイル一覧・削除成功: ボリューム={volName}");
    }

    [Fact]
    public async Task S3_PinnedPersonalHashKeepsPendingOverwritePrivate()
    {
        string volume = $"s3-pinned-hash-{Guid.NewGuid():N}";
        byte[] master = E2eeCrypto.GenerateMasterKey();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, salt, 1000);
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(master, fileSalt);
        try
        {
            var (nonce, wrapped, tag) = E2eeCrypto.WrapMasterKey(master, kek);
            await Api.CreateVolumeAsync(volume, RustFsFixture.Username, nonce, wrapped, tag, salt, 1000);
            await Api.MountAsync(volume);
            using var readerHttp = CreateAuthClient();
            var reader = new CistaNasApiClient(readerHttp);

            byte[] oldPlain = [1, 2, 3, 4];
            byte[] newPlain = [5, 6, 7, 8];
            byte[] oldCipher = E2eeCrypto.EncryptChunk(oldPlain, fileKey, 0, fileSalt, isFirstChunk: true);
            byte[] newCipher = E2eeCrypto.EncryptChunk(newPlain, fileKey, 0, fileSalt, isFirstChunk: true);
            string oldHash = Convert.ToHexString(SHA256.HashData(oldCipher));
            string newHash = Convert.ToHexString(SHA256.HashData(newCipher));
            var (fileId, lease) = await Api.CreateFileAsync(
                volume, E2eeCrypto.EncryptFilename("pinned.bin", master), oldCipher.Length, 1);
            try
            {
                await Api.UploadChunkAsync(volume, fileId, 0, oldCipher, lease);
                long oldGeneration = (await Api.FinalizeFileAsync(volume, fileId, oldCipher.Length, lease, 1)).GetValueOrDefault();
                Assert.True(oldGeneration > 0);

                // Hold the body of a real HTTP overwrite open while the server owns the volume gate.
                // A generation-pinned reader must finish while an ordinary unpinned reader waits.
                using var writerHttp = CreateAuthClient();
                using var pending = new HeldChunkContent(newCipher);
                pending.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using var request = new HttpRequestMessage(HttpMethod.Post,
                    $"/api/v1/e2ee/{volume}/upload-chunk/{fileId}/0?replace=true") { Content = pending };
                request.Headers.Add("X-CistaNAS-Write-Lease", lease);
                request.Headers.Add("X-Chunk-KeyEpoch", "0");
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                var upload = writerHttp.SendAsync(request, deadline.Token);
                Task<(string? Hash, int Revision)>? unpinned = null;
                try
                {
                    await pending.Started.Task.WaitAsync(deadline.Token);
                    // First client-side bytes do not prove that Kestrel has entered the volume gate.
                    // Require observed blocking on the unpinned route before measuring the pinned route.
                    // Any early probe must still return the correct committed hash; never skip this proof.
                    var probeUntil = System.Diagnostics.Stopwatch.StartNew();
                    while (true)
                    {
                        Assert.False(upload.IsCompleted);
                        unpinned = reader.GetChunkHashAsync(volume, fileId, 0, ct: deadline.Token);
                        if (!ReferenceEquals(unpinned, await Task.WhenAny(unpinned, Task.Delay(1500, deadline.Token))))
                            break;
                        Assert.Equal((oldHash, 0), await unpinned);
                        Assert.True(probeUntil.Elapsed < TimeSpan.FromSeconds(12),
                            "The deliberately held HTTP upload did not acquire the volume gate.");
                        await Task.Delay(100, deadline.Token);
                    }
                    Assert.Equal((oldHash, 0), await reader.GetChunkHashAsync(volume, fileId, 0,
                        contentGeneration: oldGeneration, ct: deadline.Token).WaitAsync(TimeSpan.FromSeconds(12)));
                    Assert.False(upload.IsCompleted);
                    Assert.False(unpinned.IsCompleted);
                }
                finally
                {
                    pending.Release.TrySetResult();
                    using var result = await upload.WaitAsync(deadline.Token);
                    result.EnsureSuccessStatusCode();
                }
                Assert.Equal((oldHash, 0), await unpinned!.WaitAsync(deadline.Token));
                Assert.Equal((oldHash, 0), await reader.GetChunkHashAsync(volume, fileId, 0, contentGeneration: oldGeneration));
                Assert.Equal((oldHash, 0), await reader.GetChunkHashAsync(volume, fileId, 0));
                Assert.Equal((newHash, 1), await Api.GetChunkHashAsync(volume, fileId, 0, lease, oldGeneration));
                var oldRead = await reader.DownloadChunkAsync(volume, fileId, 0, contentGeneration: oldGeneration);
                Assert.Equal(oldPlain, E2eeCrypto.DecryptChunk(oldRead.Data, fileKey, 0, out _));

                long newGeneration = (await Api.FinalizeFileAsync(volume, fileId, newCipher.Length, lease, 1)).GetValueOrDefault();
                Assert.True(newGeneration > oldGeneration);
                await Assert.ThrowsAsync<E2eeReadIntegrityChangedException>(() =>
                    reader.GetChunkHashAsync(volume, fileId, 0, contentGeneration: oldGeneration));
                Assert.Equal((newHash, 1), await reader.GetChunkHashAsync(volume, fileId, 0, contentGeneration: newGeneration));
                Assert.Equal((newHash, 1), await reader.GetChunkHashAsync(volume, fileId, 0));
                var newRead = await reader.DownloadChunkAsync(volume, fileId, 0, contentGeneration: newGeneration);
                Assert.Equal(newPlain, E2eeCrypto.DecryptChunk(newRead.Data, fileKey, 0, out _));
            }
            finally
            {
                await Api.ReleaseWriteLeaseAsync(volume, fileId, lease);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(master);
        }
    }

    private sealed class HeldChunkContent(byte[] body) : HttpContent
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override bool TryComputeLength(out long length)
        {
            length = body.Length;
            return true;
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(body.AsMemory(0, 1));
            await stream.FlushAsync();
            Started.TrySetResult();
            await Release.Task.WaitAsync(TimeSpan.FromSeconds(40));
            await stream.WriteAsync(body.AsMemory(1));
        }
    }

    [Fact]
    public async Task S3_05_E2EE_Volume_FullFlow()
    {
        // 既存の AspireHttpTests.E2eeVolume_FullFlow_ViaHttp（local）と同等のフローを S3 バックエンドで検証
        string volName = $"s3-e2ee-{Guid.NewGuid():N}";

        byte[] masterKey = E2eeCrypto.GenerateMasterKey();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, salt, 1000);
        var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(masterKey, kek);
        CryptographicOperations.ZeroMemory(kek);

        using var authClient = CreateAuthClient();

        // E2EE ボリューム作成
        var createResp = await authClient.PostAsJsonAsync("/api/v1/e2ee/create-volume", new
        {
            volumeName = volName,
            username = RustFsFixture.Username,
            wrappedMasterKey = new
            {
                kdf = new { algorithm = "pbkdf2-sha256", iterations = 1000, salt },
                wrappedMasterKey = new { algorithm = "aes-256-gcm", nonce, ciphertext = ct, tag },
            },
            chunkSize = 1048576,
        });
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

        // wrapped key 取得 → アンラップ検証
        var wkResp = await authClient.GetAsync($"/api/v1/e2ee/{volName}/wrapped-key/{RustFsFixture.Username}");
        Assert.Equal(HttpStatusCode.OK, wkResp.StatusCode);
        var wkJson = await wkResp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();

        byte[] rSalt = Convert.FromBase64String(wkJson.GetProperty("kdf").GetProperty("salt").GetString()!);
        int rIter = wkJson.GetProperty("kdf").GetProperty("iterations").GetInt32();
        byte[] rNonce = Convert.FromBase64String(wkJson.GetProperty("wrappedMasterKey").GetProperty("nonce").GetString()!);
        byte[] rCt = Convert.FromBase64String(wkJson.GetProperty("wrappedMasterKey").GetProperty("ciphertext").GetString()!);
        byte[] rTag = Convert.FromBase64String(wkJson.GetProperty("wrappedMasterKey").GetProperty("tag").GetString()!);

        byte[] clientKek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, rSalt, rIter);
        byte[] clientMasterKey = E2eeCrypto.UnwrapMasterKey(rNonce, rCt, rTag, clientKek);
        CryptographicOperations.ZeroMemory(clientKek);
        Assert.Equal(masterKey, clientMasterKey);

        // ファイル ラウンドトリップ
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(clientMasterKey, fileSalt);
        byte[] plainData = RandomNumberGenerator.GetBytes(1000);
        byte[] encData = E2eeCrypto.EncryptChunk(plainData, fileKey, 0, fileSalt, isFirstChunk: true);

        var createFileResp = await authClient.PostAsJsonAsync($"/api/v1/e2ee/{volName}/create-file",
            new { encryptedName = "enc-s3-test-file", encryptedLength = encData.Length, chunkCount = 1 });
        Assert.Equal(HttpStatusCode.Created, createFileResp.StatusCode);
        var cfJson = await createFileResp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        string fileId = cfJson.GetProperty("fileId").GetString()!;
        string writeLease = cfJson.GetProperty("writeLeaseToken").GetString()!;

        using var upload = new HttpRequestMessage(HttpMethod.Post,
            $"/api/v1/e2ee/{volName}/upload-chunk/{fileId}/0")
        { Content = new ByteArrayContent(encData) };
        upload.Headers.Add("X-CistaNAS-Write-Lease", writeLease);
        await authClient.SendAsync(upload);

        var downloadResp = await authClient.GetAsync($"/api/v1/e2ee/{volName}/download-chunk/{fileId}/0");
        byte[] downloaded = await downloadResp.Content.ReadAsByteArrayAsync();

        byte[] decrypted = E2eeCrypto.DecryptChunk(downloaded, fileKey, 0, out var extractedSalt);
        Assert.Equal(fileSalt, extractedSalt);
        Assert.Equal(plainData, decrypted);

        CryptographicOperations.ZeroMemory(clientMasterKey);
        output.WriteLine($"S3 E2EE フルフロー成功: ボリューム={volName}");
    }

    [Fact]
    public async Task S3_06_E2EE_MultiChunk_UploadDownload()
    {
        string volName = $"s3-multichunk-{Guid.NewGuid():N}";

        byte[] masterKey = E2eeCrypto.GenerateMasterKey();
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, salt, 1000);
        var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(masterKey, kek);
        CryptographicOperations.ZeroMemory(kek);

        using var authClient = CreateAuthClient();
        await Api.CreateVolumeAsync(volName, RustFsFixture.Username, nonce, ct, tag, salt, 1000);

        var wkInfo = await Api.GetWrappedKeyAsync(volName, RustFsFixture.Username);
        byte[] clientKek = E2eeCrypto.DeriveKek(RustFsFixture.Username, RustFsFixture.Password, wkInfo.KdfSalt, wkInfo.KdfIterations);
        byte[] clientMasterKey = E2eeCrypto.UnwrapMasterKey(
            wkInfo.WrappedNonce, wkInfo.WrappedCiphertext, wkInfo.WrappedTag, clientKek);
        CryptographicOperations.ZeroMemory(clientKek);

        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(clientMasterKey, fileSalt);

        byte[][] plainChunks =
        [
            RandomNumberGenerator.GetBytes(500),
            RandomNumberGenerator.GetBytes(300),
            RandomNumberGenerator.GetBytes(100),
        ];
        byte[][] encChunks =
        [
            E2eeCrypto.EncryptChunk(plainChunks[0], fileKey, 0, fileSalt, isFirstChunk: true),
            E2eeCrypto.EncryptChunk(plainChunks[1], fileKey, 1, fileSalt, isFirstChunk: false),
            E2eeCrypto.EncryptChunk(plainChunks[2], fileKey, 2, fileSalt, isFirstChunk: false),
        ];

        long totalLen = encChunks.Sum(c => c.Length);
        var (fileId, writeLease) = await Api.CreateFileAsync(volName, "multi-chunk-s3", totalLen, 3);

        for (int i = 0; i < 3; i++)
            await Api.UploadChunkAsync(volName, fileId, i, encChunks[i], writeLease);

        Assert.Empty(await Api.ListFilesAsync(volName));
        await Assert.ThrowsAsync<HttpRequestException>(() => Api.DownloadChunkAsync(volName, fileId, 0));
        await Api.FinalizeFileAsync(volName, fileId, totalLen, writeLease, 3);

        // 全チャンク復号検証
        for (int i = 0; i < 3; i++)
        {
            var (downloaded, _, _) = await Api.DownloadChunkAsync(volName, fileId, i);
            byte[] decrypted = E2eeCrypto.DecryptChunk(downloaded, fileKey, i, fileSalt);
            Assert.Equal(plainChunks[i], decrypted);
        }

        await Api.ReleaseWriteLeaseAsync(volName, fileId, writeLease);

        CryptographicOperations.ZeroMemory(clientMasterKey);
        output.WriteLine($"S3 E2EE マルチチャンク成功: ボリューム={volName}");
    }

    [Fact]
    public async Task S3_07_Media_Streaming_Token()
    {
        // ストリーミングトークン発行エンドポイントの動作確認
        string volName = $"s3-stream-{Guid.NewGuid():N}";
        using var authClient = CreateAuthClient();

        // ボリューム作成（作成時に自動マウントされる）
        await authClient.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volName, username = RustFsFixture.Username, password = "f", encrypted = false,
        });

        // 小さなメディアファイルをアップロード
        byte[] mediaData = RandomNumberGenerator.GetBytes(4096);
        await authClient.PostAsync($"/api/v1/files/{volName}/video.mp4", new ByteArrayContent(mediaData));

        // トークン発行（StreamTokenRequest: volumeName / fileName）
        var tokenResp = await authClient.PostAsJsonAsync("/api/v1/stream/token", new
        {
            volumeName = volName, fileName = "video.mp4",
        });
        Assert.Equal(HttpStatusCode.OK, tokenResp.StatusCode);
        var tokenJson = await tokenResp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.False(string.IsNullOrEmpty(tokenJson.GetProperty("token").GetString()));

        output.WriteLine($"S3 ストリーミングトークン発行確認: Status={tokenResp.StatusCode}");
    }

    [Fact]
    public async Task S3_08_Object_Persisted_In_S3()
    {
        // ボリュームメタデータが実際に S3 に保存されていることを確認（バックエンドの検証）
        string volume = "s3-persisted-" + Guid.NewGuid().ToString("N");
        using var auth = CreateAuthClient();
        using var created = await auth.PostAsJsonAsync("/api/v1/volumes/", new
        {
            name = volume, username = RustFsFixture.Username, password = "f", encrypted = false,
        });
        created.EnsureSuccessStatusCode();
        using var s3 = new AmazonS3Client(RustFsFixture.AccessKey, RustFsFixture.SecretKey, new AmazonS3Config
        {
            RegionEndpoint = Amazon.RegionEndpoint.USEast1,
            ServiceURL = fixture.RustFsEndpoint,
            ForcePathStyle = true,
        });

        // バケット内のオブジェクト一覧を取得
        var listResp = await s3.ListObjectsV2Async(new ListObjectsV2Request
        {
            BucketName = RustFsFixture.Bucket,
            Prefix = volume + "/",
            MaxKeys = 10,
        });

        // Other tests and previous runs must not supply this test's evidence.
        Assert.Contains(listResp.S3Objects ?? [], obj => obj.Key == volume + "/volume.json");
        output.WriteLine($"S3 バケット内オブジェクト数: {listResp.S3Objects?.Count ?? 0}");
    }
}
