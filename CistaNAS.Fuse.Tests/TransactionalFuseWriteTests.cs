using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Fuse.Tests;

public sealed class TransactionalFuseWriteTests
{
    private const int ChunkSize = 4096;
    private const string Volume = "vol";
    private const string PlainName = "plain.txt";
    private sealed class FakeExistingE2eeFileServer(byte[] masterKey, byte[] plain, byte[] fileKey, byte[] fileSalt) : HttpMessageHandler
    {
        public const string FileId = "f1";
        private readonly byte[] _storedChunk = E2eeCrypto.EncryptChunk(plain, fileKey, 0, fileSalt, isFirstChunk: true);

        /// <summary>差分アップロードされた暗号文（チャンクインデックス → 暗号文）。</summary>
        public Dictionary<int, byte[]> UploadedChunks { get; } = new();

        /// <summary>upload-chunk リクエストの総数（再送検出用）。</summary>
        public int UploadCount { get; private set; }
        public int FinalizeCount { get; private set; }
        public bool RejectFinalize { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            string op = segments.Length >= 5 ? segments[4] : "";

            if (op == "entries" && request.Method == HttpMethod.Get && segments.Length == 5)
            {
                int chunkCount = (plain.Length + ChunkSize - 1) / ChunkSize;
                string encName = E2eeCrypto.EncryptFilename(PlainName, masterKey);
                long encLength = E2eeCrypto.SaltSize + plain.Length + (long)E2eeCrypto.ChunkOverhead * chunkCount;
                var payload = new
                {
                    files = new[]
                    {
                        new
                        {
                            fileId = FileId,
                            encryptedName = encName,
                            encryptedLength = encLength,
                            chunkCount,
                            createdAt = "2026-01-01T00:00:00Z",
                            modifiedAt = "2026-01-01T00:00:00Z",
                        },
                    },
                };
                return JsonR(HttpStatusCode.OK, JsonSerializer.Serialize(payload));
            }

            // .../files/{id}/write-lease/renew
            if (op == "files" && segments.Length >= 7 && segments[6] == "write-lease"
                && segments[^1] == "renew" && request.Method == HttpMethod.Post)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));

            // .../files/{id}/write-lease
            if (op == "files" && segments.Length >= 6 && segments[^1] == "write-lease")
            {
                if (request.Method == HttpMethod.Post)
                    return JsonR(HttpStatusCode.OK, """{"token":"lease-1"}""");
                if (request.Method == HttpMethod.Delete)
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "download-chunk" && request.Method == HttpMethod.Get)
            {
                Assert.Equal(0, int.Parse(segments[6]));
                var res = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(_storedChunk) };
                res.Headers.Add("X-Chunk-Revision", "0");
                return Task.FromResult(res);
            }

            if (op == "chunk-hash" && request.Method == HttpMethod.Get)
                return JsonR(HttpStatusCode.OK, JsonSerializer.Serialize(new
                {
                    hash = Convert.ToHexString(SHA256.HashData(_storedChunk)), revision = 0
                }));

            if (op == "upload-chunk" && request.Method == HttpMethod.Post)
            {
                int index = int.Parse(segments[6]);
                UploadedChunks[index] = request.Content!.ReadAsByteArrayAsync(ct).GetAwaiter().GetResult();
                UploadCount++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "finalize-file" && request.Method == HttpMethod.Patch)
            {
                FinalizeCount++;
                return Task.FromResult(new HttpResponseMessage(RejectFinalize ? HttpStatusCode.BadRequest : HttpStatusCode.NoContent));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        private static Task<HttpResponseMessage> JsonR(HttpStatusCode code, string json) => Task.FromResult(new HttpResponseMessage(code)
        {
            Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json"),
        });
    }

    [Fact]
    public async Task PendingCreateAttributesAreVisibleOnlyThroughItsHandle()
    {
        if (!OperatingSystem.IsLinux()) return;
        byte[] master = RandomNumberGenerator.GetBytes(32);
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt);
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize, new E2eeKeyRing(master));
        await using var adapter = new E2eeFuseAdapter(fs, new()
        {
            MountPoint = Path.GetTempPath(), CommitOnRelease = false,
        });
        const string pending = "new.txt";
        ulong handle = await adapter.OpenAsync(pending, write: true, create: true, truncate: false);
        try
        {
            Assert.Equal(0, adapter.GetOpenFileAttr(handle).Length);
            await adapter.WriteAsync(handle, new byte[] { 4, 5, 6 }, 0);
            Assert.Equal(3, adapter.GetOpenFileAttr(handle).Length);
            await Assert.ThrowsAsync<FileNotFoundException>(() => adapter.GetAttrAsync(pending));
            Assert.DoesNotContain(await adapter.ReadDirAsync(""), entry => entry.Name == pending);
        }
        finally { await adapter.ReleaseAsync(handle); }
        Assert.Equal(0, server.FinalizeCount);
        await Assert.ThrowsAsync<FileNotFoundException>(() => adapter.GetAttrAsync(pending));
    }

    [Theory]
    [InlineData(false, false, 0)]
    [InlineData(true, false, 1)]
    [InlineData(true, true, 1)]
    public async Task TransactionalFuseReleaseDoesNotPublishWithoutAnExplicitFlush(
        bool flush, bool rejectFinalize, int expectedFinalizes)
    {
        if (!OperatingSystem.IsLinux()) return;
        byte[] master = RandomNumberGenerator.GetBytes(32);
        byte[] salt = E2eeCrypto.GenerateFileSalt();
        byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
        using var server = new FakeExistingE2eeFileServer(master, [1, 2, 3, 4], key, salt)
        {
            RejectFinalize = rejectFinalize,
        };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://127.0.0.1/") };
        await using var fs = new E2eeFileSystem(new CistaNasApiClient(http), Volume, ChunkSize, new E2eeKeyRing(master));
        await using var adapter = new E2eeFuseAdapter(fs, new E2eeFuseMountOptions
        {
            MountPoint = Path.GetTempPath(), CommitOnRelease = false,
        });
        ulong handle = await adapter.OpenAsync(PlainName, write: true, create: false, truncate: false);
        await adapter.WriteAsync(handle, new byte[] { 9 }, 0);
        if (rejectFinalize)
            await Assert.ThrowsAsync<HttpRequestException>(() => adapter.FlushAsync(handle));
        else if (flush)
            await adapter.FlushAsync(handle);
        await adapter.ReleaseAsync(handle);
        Assert.Equal(expectedFinalizes, server.FinalizeCount);
        if (flush) Assert.NotEmpty(server.UploadedChunks);
    }

}
