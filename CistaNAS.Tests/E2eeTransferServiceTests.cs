using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto;
using Xunit;

namespace CistaNAS.Tests;

/// <summary>
/// E2eeFileTransferService のチャンク暗号化ラウンドトリップ検証。
/// FakeE2eeServer でサーバーの /e2ee エンドポイントを模倣し、
/// 暗号文の保存 / 取得と write-lease ヘッダーの付与を確認する。
/// </summary>
public class E2eeTransferServiceTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UploadReportsTheEncryptionEpochOfEachChunk(bool v2)
    {
        var (service, server) = CreateService(1024, v2);
        using var source = new MemoryStream(new byte[1025]);
        await service.UploadAsync(Volume, "epoch.bin", source, 1025);
        Assert.Equal(2, server.UploadEpochHeaders.Count);
        Assert.All(server.UploadEpochHeaders, value => Assert.Equal(v2 ? "1" : "0", value));
    }
    [Theory]
    [InlineData(false, -1)]
    [InlineData(false, 1)]
    [InlineData(true, -1)]
    [InlineData(true, 1)]
    public async Task DecryptedDownload_RejectsMismatchWithDeclaredFileLength(bool v2, int difference)
    {
        var (service, server) = CreateService(1024, v2);
        using var input = new MemoryStream(new byte[1500]);
        await service.UploadAsync(Volume, "changed.bin", input, 1500);
        server.LastCreated!.EncryptedLength += difference;
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
        {
            using var output = await service.OpenDecryptedAsync(Volume, server.LastCreated);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellationAfterFinalDownloadChunk_CannotReturnPlaintext(bool v2)
    {
        var (service, server) = CreateService(1024, v2);
        using var input = new MemoryStream(new byte[1500]);
        await service.UploadAsync(Volume, "cancelled.bin", input, 1500);
        using var stop = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            using var output = await service.OpenDecryptedAsync(Volume, server.LastCreated!, new CancelProgress(stop), stop.Token);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellationAfterLastChunk_DoesNotFinalizeUpload(bool v2)
    {
        var (service, server) = CreateService(1024, v2);
        using var stop = new CancellationTokenSource();
        using var input = new MemoryStream(new byte[3]);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.UploadAsync(Volume, "file.bin", input, 3,
            new CancelProgress(stop), stop.Token));
        Assert.Equal(0, server.FinalizedCount);
        Assert.Equal(1, server.DeletedCount);
        Assert.Equal(1, server.ReleasedCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LostFinalizeResponse_DoesNotDeleteCommittedUpload(bool v2)
    {
        var (service, server) = CreateService(1024, v2);
        server.LoseFinalizeResponse = true;
        using var input = new MemoryStream(new byte[3]);
        await Assert.ThrowsAsync<HttpRequestException>(() => service.UploadAsync(Volume, "file.bin", input, 3));
        Assert.Equal(1, server.FinalizedCount);
        Assert.Equal(0, server.DeletedCount);
        Assert.Equal(1, server.ReleasedCount);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1024)]
    [InlineData(1025)]
    public async Task PickerUpload_StreamsAndPreservesHashAcrossChunkBoundaries(int length)
    {
        var (service, server) = CreateService(1024);
        byte[] original = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        using var input = new NonSeekableInput(original);
        await service.UploadAsync(Volume, "picked.bin", input, length, requireUniqueName: true);
        using var output = await service.OpenDecryptedAsync(Volume, server.LastCreated!);
        Assert.Equal(length, output.Length);
        Assert.Equal(SHA256.HashData(original), SHA256.HashData(output.ToArray()));
        Assert.Equal(1, server.FinalizedCount);
        Assert.Equal(2, server.CatalogReads);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1024, 1025)]
    [InlineData(1025, 1024)]
    public async Task PickerUpload_AbortsAndDoesNotCommitWhenProviderLiesAboutLength(int declared, int actual)
    {
        var (service, server) = CreateService(1024);
        using var input = new NonSeekableInput(new byte[actual]);
        Exception? error = await Record.ExceptionAsync(() => service.UploadAsync(Volume, "picked.bin", input, declared,
            requireUniqueName: true));
        if (declared > actual) Assert.IsType<EndOfStreamException>(error);
        else Assert.IsType<InvalidDataException>(error);
        Assert.Equal(0, server.FinalizedCount);
        Assert.Equal(1, server.DeletedCount);
        Assert.Equal(1, server.ReleasedCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PickerUpload_DoesNotReplaceADuplicate(bool concurrent)
    {
        var (service, server) = CreateService(1024);
        server.ExistingName = E2eeCrypto.EncryptFilename("picked.bin", MasterKey);
        server.RevealDuplicateAfterCreate = concurrent;
        using var input = new NonSeekableInput([1, 2, 3]);
        await Assert.ThrowsAsync<IOException>(() =>
            service.UploadAsync(Volume, "Picked.Bin", input, 3, requireUniqueName: true));
        Assert.Equal(0, server.FinalizedCount);
        Assert.Equal(concurrent, server.LastCreated is not null);
        Assert.Equal(concurrent ? 1 : 0, server.DeletedCount);
    }

    [Fact]
    public async Task PickerUpload_RefusesServerWithoutAnEntriesCatalog()
    {
        var (service, server) = CreateService();
        server.SupportsCatalog = false;
        using var input = new NonSeekableInput([1, 2, 3]);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.UploadAsync(Volume, "picked.bin", input, 3, requireUniqueName: true));
        Assert.Null(server.LastCreated);
    }

    private sealed class NonSeekableInput(byte[] data) : MemoryStream(data)
    {
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }
        public override long Seek(long offset, SeekOrigin loc) => throw new NotSupportedException();
    }

    private sealed class CancelProgress(CancellationTokenSource stop) : IProgress<double>
    { public void Report(double value) { if (value == 100) stop.Cancel(); } }

    private const string Volume = "vol";
    private static readonly byte[] MasterKey = E2eeCrypto.GenerateMasterKey();

    private static (E2eeFileTransferService Svc, FakeE2eeServer Server) CreateService(int chunkSize = 64 * 1024, bool v2 = false)
    {
        var server = new FakeE2eeServer();
        var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        var session = new E2eeSession();
        session.StoreKey(Volume, MasterKey, chunkSize);
        if (v2) session.StoreV2State(Volume, Guid.NewGuid().ToString("N"),
            new Dictionary<int, byte[]> { [1] = E2eeV2.GenerateGroupKey() });
        return (new E2eeFileTransferService(new CistaNasApiClient(http), session), server);
    }

    [Fact]
    public async Task アップロードからダウンロードへのラウンドトリップ()
    {
        (var svc, var server) = CreateService(chunkSize: 1024); // 小さいチャンクで複数チャンク化
        byte[] plain = Encoding.UTF8.GetBytes(new string('A', 2500)); // 3 チャンク (1024,1024,452)

        string fileId;
        int chunkCount;
        using (var input = new MemoryStream(plain))
        {
            (fileId, chunkCount) = await svc.UploadAsync(Volume, "test.bin", input, plain.Length);
        }

        Assert.Equal(3, chunkCount);
        Assert.Equal(3, server.GetChunkCount(fileId));

        var entry = new E2eeFileEntry
        {
            FileId = fileId,
            EncryptedName = "enc",
            EncryptedLength = plain.Length + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead * chunkCount,
            ChunkCount = chunkCount,
        };

        using MemoryStream output = await svc.OpenDecryptedAsync(Volume, entry);
        Assert.Equal(plain, output.ToArray());
    }

    [Fact]
    public async Task アップロード時にwrite_leaseヘッダーが必須()
    {
        (var svc, var server) = CreateService();
        byte[] plain = [1, 2, 3];
        using var input = new MemoryStream(plain);
        (string fileId, _) = await svc.UploadAsync(Volume, "small.bin", input, plain.Length);

        // upload-chunk は lease ヘッダーなしでは 400 を返すFakeになっている
        Assert.All(server.ChunkLeaseHeaders.Values, t => Assert.False(string.IsNullOrEmpty(t)));
    }

    [Fact]
    public async Task 暗号化チャンクは平文と一致しない()
    {
        (var svc, var server) = CreateService();
        byte[] plain = Encoding.UTF8.GetBytes("secret-content");
        using var input = new MemoryStream(plain);
        (string fileId, _) = await svc.UploadAsync(Volume, "sec.txt", input, plain.Length);

        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        byte[] enc0 = await http.GetByteArrayAsync($"/api/v1/e2ee/{Volume}/download-chunk/{fileId}/0");
        Assert.NotEqual(plain, enc0);
        // chunk 0 は先頭に fileSalt (16B) を含むため平文より長い
        Assert.True(enc0.Length > plain.Length);
    }

    [Fact]
    public void ファイル名の暗号化ラウンドトリップと誤鍵失敗()
    {
        string enc = E2eeCrypto.EncryptFilename("写真.jpg", MasterKey);
        Assert.Equal("写真.jpg", E2eeCrypto.DecryptFilename(enc, MasterKey));
        byte[] wrongKey = E2eeCrypto.GenerateMasterKey();
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () => E2eeCrypto.DecryptFilename(enc, wrongKey));
        Assert.Null(E2eeFileTransferService.TryDecryptName(enc, wrongKey));
    }

    [Fact]
    public void 平文長計算()
    {
        var entry = new E2eeFileEntry { FileId = "f", EncryptedName = "e", EncryptedLength = 100 + 16 + E2eeCrypto.ChunkOverhead * 2, ChunkCount = 2 };
        Assert.Equal(100, E2eeFileTransferService.ComputePlainLength(entry));
    }

    /// <summary>
    /// 回帰: Dokan 差分保存で再暗号化されたチャンク（revision >= 1）は AAD に revision が bind される。
    /// DownloadAsync が revision を無視して revision=0 で復号すると CryptographicException で開けなくなる。
    /// </summary>
    [Fact]
    public async Task Dokan編集済みrevision付きチャンクを復号できる()
    {
        (var svc, var server) = CreateService(chunkSize: 1024);
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(MasterKey, fileSalt);
        byte[] plain0 = new byte[1024];
        Array.Fill(plain0, (byte)0x5A);
        byte[] plain1 = Encoding.UTF8.GetBytes("edited via dokan mount");

        byte[] enc0 = E2eeCrypto.EncryptChunk(plain0, fileKey, 0, fileSalt, isFirstChunk: true, revision: 0);
        byte[] enc1 = E2eeCrypto.EncryptChunk(plain1, fileKey, 1, fileSalt, isFirstChunk: false, revision: 1);

        // AAD に revision が含まれることの確認（revision 0 ではチャンク 1 は復号失敗）
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () => E2eeCrypto.DecryptChunk(enc1, fileKey, 1, fileSalt, revision: 0));

        string fileId = server.SeedFile((0, enc0, 0), (1, enc1, 1));
        var entry = new E2eeFileEntry
        {
            FileId = fileId,
            EncryptedName = "enc",
            EncryptedLength = plain0.Length + plain1.Length + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead * 2,
            ChunkCount = 2,
        };

        using MemoryStream output = await svc.OpenDecryptedAsync(Volume, entry);
        byte[] expected = [.. plain0, .. plain1];
        Assert.Equal(expected, output.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IncompleteUpload_IsNotFinalizedAndRollsBack(bool v2)
    {
        (var svc, var server) = CreateService(1024, v2);
        using var input = new MemoryStream(new byte[1024]);
        await Assert.ThrowsAsync<EndOfStreamException>(() => svc.UploadAsync(Volume, "partial.bin", input, 1025));
        Assert.Equal(0, server.FinalizedCount);
        Assert.Equal(1, server.DeletedCount);
        Assert.Equal(1, server.ReleasedCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeclaredLength_LeavesTrailingInputUnreadAndRoundTrips(bool v2)
    {
        (var svc, var server) = CreateService(1024, v2);
        byte[] inputBytes = Enumerable.Range(0, 2500).Select(i => (byte)i).ToArray();
        using var input = new MemoryStream(inputBytes);
        await svc.UploadAsync(Volume, "bounded.bin", input, 1500);
        Assert.Equal(1500, input.Position);
        using var output = await svc.OpenDecryptedAsync(Volume, server.LastCreated!);
        Assert.Equal(inputBytes[..1500], output.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DecryptedChunk_IsErasedWhenOutputWriteFails(bool v2)
    {
        (var svc, var server) = CreateService(1024, v2);
        using var input = new MemoryStream(new byte[] { 1, 2, 3 });
        await svc.UploadAsync(Volume, "secret.bin", input, 3);
        using var output = new FailingOutput();
        await Assert.ThrowsAsync<IOException>(() => svc.DownloadAsync(Volume, server.LastCreated!, output));
        Assert.NotNull(output.WrittenBuffer);
        Assert.All(output.WrittenBuffer!, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CorruptedLaterChunk_IsRejectedBeforeOutputWrite(bool v2)
    {
        (var svc, var server) = CreateService(1024, v2);
        using var input = new MemoryStream(new byte[2500]);
        await svc.UploadAsync(Volume, "corrupt.bin", input, input.Length);
        server.CorruptChunk(server.LastCreated!.FileId, 1);
        using var output = new MemoryStream();

        await Assert.ThrowsAnyAsync<CryptographicException>(() =>
            svc.DownloadAsync(Volume, server.LastCreated!, output));
        Assert.Empty(output.ToArray());
    }

    private sealed class FailingOutput : MemoryStream
    {
        public byte[]? WrittenBuffer { get; private set; }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            Assert.True(System.Runtime.InteropServices.MemoryMarshal.TryGetArray(buffer, out var segment));
            WrittenBuffer = segment.Array;
            return ValueTask.FromException(new IOException("Output failure"));
        }
    }
}

/// <summary>E2EE チャンク転送エンドポイントのインメモリFake。</summary>
internal sealed class FakeE2eeServer : HttpMessageHandler
{
    public List<string?> UploadEpochHeaders { get; } = [];
    private readonly Dictionary<(string FileId, int Index), byte[]> _chunks = new();
    private readonly Dictionary<(string FileId, int Index), int> _revisions = new();
    private readonly Dictionary<(string FileId, int Index), string> _leaseHeaders = new();
    private int _nextFileId = 1;
    public E2eeFileEntry? LastCreated { get; private set; }
    public List<int> DownloadRequests { get; } = [];
    public void CorruptChunk(string fileId, int index) => _chunks[(fileId, index)][^1] ^= 1;
    public string? ExistingName { get; set; }
    public bool RevealDuplicateAfterCreate { get; set; }
    public bool SupportsCatalog { get; set; } = true;
    public int CatalogReads { get; private set; }
    public bool LoseFinalizeResponse { get; set; }
    public int FinalizedCount { get; private set; }
    public int DeletedCount { get; private set; }
    public int ReleasedCount { get; private set; }

    public Dictionary<(string FileId, int Index), string> ChunkLeaseHeaders => _leaseHeaders;

    public int GetChunkCount(string fileId) => _chunks.Keys.Count(k => k.FileId == fileId);

    /// <summary>指定 revision で暗号化済みのチャンクを直接シードする（Dokan 差分保存済みファイルの再現用）。</summary>
    public string SeedFile(params (int Index, byte[] Data, int Revision)[] chunks)
    {
        string fileId = $"seed{_nextFileId++}";
        foreach (var (index, data, revision) in chunks)
        {
            _chunks[(fileId, index)] = data;
            _revisions[(fileId, index)] = revision;
        }
        return fileId;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        string path = request.RequestUri!.AbsolutePath;
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);

        // /api/v1/e2ee/{vol}/...
        if (segments.Length >= 4 && segments[2] == "e2ee")
        {
            string op = segments[4];

            if (op == "entries" && request.Method == HttpMethod.Get && SupportsCatalog)
            {
                CatalogReads++;
                object[] files = ExistingName is not null && (!RevealDuplicateAfterCreate || LastCreated is not null)
                    ? [new { fileId = "existing", encryptedName = ExistingName }] : [];
                return Task.FromResult(Json(HttpStatusCode.OK, JsonSerializer.Serialize(new { revision = 42, files })));
            }

            if (op == "create-file" && request.Method == HttpMethod.Post)
            {
                using var body = System.Text.Json.JsonDocument.Parse(request.Content!.ReadAsStringAsync(ct).GetAwaiter().GetResult());
                var root = body.RootElement;
                string fileId = root.TryGetProperty("fileId", out var id) && id.ValueKind == System.Text.Json.JsonValueKind.String
                    ? id.GetString()! : $"f{_nextFileId++}";
                LastCreated = new E2eeFileEntry
                {
                    FileId = fileId,
                    EncryptedName = root.GetProperty("encryptedName").GetString()!,
                    EncryptedLength = root.GetProperty("encryptedLength").GetInt64(),
                    ChunkCount = root.GetProperty("chunkCount").GetInt32(),
                    KeyEpoch = root.GetProperty("keyEpoch").GetInt32(),
                    WrappedFileKey = root.GetProperty("wrappedFileKey").Deserialize<WrappedAeadKey>(
                        new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true }),
                };
                return Task.FromResult(Json(HttpStatusCode.Created, $$"""{"fileId":"{{fileId}}","writeLeaseToken":"lease-1","uploadPending":true}"""));
            }

            if (op == "upload-chunk" && request.Method == HttpMethod.Post)
            {
                UploadEpochHeaders.Add(request.Headers.TryGetValues("X-Chunk-KeyEpoch", out var epochs) ? epochs.Single() : null);
                string lease = request.Headers.TryGetValues("X-CistaNAS-Write-Lease", out var vals) ? vals.First() : "";
                if (string.IsNullOrEmpty(lease))
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest));
                string fileId = segments[5];
                int index = int.Parse(segments[6]);
                _leaseHeaders[(fileId, index)] = lease;
                _chunks[(fileId, index)] = request.Content!.ReadAsByteArrayAsync(ct).GetAwaiter().GetResult();
                _revisions[(fileId, index)] = 0;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "download-chunk" && request.Method == HttpMethod.Get)
            {
                string fileId = segments[5];
                int index = int.Parse(segments[6]);
                DownloadRequests.Add(index);
                if (!_chunks.TryGetValue((fileId, index), out var data))
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
                var res = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };
                res.Headers.Add("X-Chunk-Revision", _revisions.GetValueOrDefault((fileId, index)).ToString());
                return Task.FromResult(res);
            }

            if (op == "finalize-file" && request.Method == HttpMethod.Patch)
            {
                if (CatalogReads > 0)
                {
                    using var body = JsonDocument.Parse(request.Content!.ReadAsStringAsync(ct).GetAwaiter().GetResult());
                    Assert.Equal(42, body.RootElement.GetProperty("expectedRevision").GetInt64());
                }
                FinalizedCount++;
                if (LoseFinalizeResponse) throw new HttpRequestException("Response lost after commit");
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "files" && request.Method == HttpMethod.Delete)
            {
                if (segments.Length > 6 && segments[6] == "write-lease") ReleasedCount++;
                else DeletedCount++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (op == "write-lease" && request.Method == HttpMethod.Delete)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        }

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private static HttpResponseMessage Json(HttpStatusCode code, string json) => new(code)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json"),
    };
}
