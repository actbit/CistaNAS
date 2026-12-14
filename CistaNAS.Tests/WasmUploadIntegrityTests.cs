using System.Text.Json;
using System.Net.Http.Json;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto;
using CistaNAS.Wasm.Services;
using Microsoft.JSInterop;

namespace CistaNAS.Tests;

public sealed class WasmUploadIntegrityTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UploadSendsTheEpochUsedToEncryptEachChunk(bool v2)
    {
        using var server = new UploadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var source = new MemoryStream(new byte[1025]);
        if (v2) await transfer.UploadV2Async("vol", "epoch.bin", source, 1025, 1024,
            new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])));
        else await transfer.UploadAsync("vol", "epoch.bin", source, 1025, 1024, "master");
        Assert.Equal(2, server.UploadEpochHeaders.Count);
        Assert.All(server.UploadEpochHeaders, value => Assert.Equal(v2 ? "1" : "0", value));
    }
    [Theory]
    [InlineData(false, -1)]
    [InlineData(false, 1)]
    [InlineData(true, -1)]
    [InlineData(true, 1)]
    public async Task DownloadRejectsContentThatDiffersFromDeclaredLength(bool v2, int difference)
    {
        using var server = new DownloadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        var entry = new CistaNAS.Wasm.Models.E2eeFileEntry
        {
            FileId = "file", EncryptedName = "name", ChunkCount = 1, EncryptedLength = E2eeCrypto.ComputeEncryptedLength(3, 1024) + difference, KeyEpoch = v2 ? 1 : 0,
            WrappedFileKey = new CistaNAS.Wasm.Models.WrappedAeadKeyParams
            { Nonce = new byte[12], Ciphertext = new byte[32], Tag = new byte[16] }
        };
        await Assert.ThrowsAsync<InvalidDataException>(() => v2
            ? transfer.DownloadAsync("vol", entry, "volume", new Dictionary<int, string> { [1] = "group" })
            : transfer.DownloadAsync("vol", entry, "master"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellationAfterLastDownloadChunk_CannotReturnPlaintext(bool v2)
    {
        using var server = new DownloadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var stop = new CancellationTokenSource();
        var entry = new CistaNAS.Wasm.Models.E2eeFileEntry
        {
            FileId = "file", EncryptedName = "name", ChunkCount = 1, EncryptedLength = E2eeCrypto.ComputeEncryptedLength(3, 1024), KeyEpoch = 1,
            WrappedFileKey = new CistaNAS.Wasm.Models.WrappedAeadKeyParams
            { Nonce = new byte[12], Ciphertext = new byte[32], Tag = new byte[16] }
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => v2
            ? transfer.DownloadAsync("vol", entry, "volume", new Dictionary<int, string> { [1] = "group" }, new CancelProgress(stop), stop.Token)
            : transfer.DownloadAsync("vol", "file", 1, "master", new CancelProgress(stop), stop.Token));
    }

    private sealed class DownloadServer : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[(int)E2eeCrypto.ComputeEncryptedLength(3, 1024)]) });
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellationAfterLastChunk_DoesNotFinalizeUpload(bool v2)
    {
        using var server = new UploadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var stop = new CancellationTokenSource();
        using var source = new MemoryStream(new byte[3]);
        var progress = new CancelProgress(stop);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => v2
            ? transfer.UploadV2Async("vol", "file.bin", source, 3, 1024, new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])), progress, stop.Token)
            : transfer.UploadAsync("vol", "file.bin", source, 3, 1024, "master", progress, stop.Token));
        Assert.Equal(0, server.Finalized);
        Assert.Equal(1, server.Deleted);
        Assert.Equal(1, server.Released);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UploadHonorsDeclaredLength_AndWipesSourceBuffers(bool v2)
    {
        using var server = new UploadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var source = new RetainingSource(Enumerable.Repeat((byte)9, 1501).ToArray());
        if (v2) await transfer.UploadV2Async("vol", "file.bin", source, 1500, 1024, new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])));
        else await transfer.UploadAsync("vol", "file.bin", source, 1500, 1024, "master");
        Assert.Equal(1500, source.Position);
        Assert.Equal(1, server.Finalized);
        Assert.Equal(0, server.Deleted);
        Assert.Equal(1, server.Released);
        Assert.NotEmpty(source.Buffers);
        foreach (byte[] buffer in source.Buffers) Assert.All(buffer, b => Assert.Equal(0, b));
    }

    private sealed class RetainingSource(byte[] bytes) : MemoryStream(bytes)
    {
        public List<byte[]> Buffers { get; } = [];
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            Assert.True(System.Runtime.InteropServices.MemoryMarshal.TryGetArray((ReadOnlyMemory<byte>)buffer, out var segment));
            Buffers.Add(segment.Array!);
            return base.ReadAsync(buffer, ct);
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        { Buffers.Add(buffer); return base.ReadAsync(buffer, offset, count, ct); }
    }
    private sealed class CancelProgress(CancellationTokenSource stop) : IProgress<double>
    { public void Report(double value) { if (value == 100) stop.Cancel(); } }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ShortSource_IsRejectedAndRolledBackInsteadOfSavingTruncatedFile(bool v2)
    {
        using var server = new UploadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var source = new MemoryStream(new byte[1499]);
        await Assert.ThrowsAsync<EndOfStreamException>(() => v2
            ? transfer.UploadV2Async("vol", "file.bin", source, 1500, 1024, new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])))
            : transfer.UploadAsync("vol", "file.bin", source, 1500, 1024, "master"));
        Assert.Equal(0, server.Finalized);
        Assert.Equal(1, server.Deleted);
        Assert.Equal(1, server.Released);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LostFinalizeResponse_DoesNotDeleteCommittedUpload(bool v2)
    {
        using var server = new UploadServer { LoseFinalizeResponse = true };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var source = new MemoryStream(new byte[3]);
        await Assert.ThrowsAsync<HttpRequestException>(() => v2
            ? transfer.UploadV2Async("vol", "file", source, 3, 1024, new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])))
            : transfer.UploadAsync("vol", "file", source, 3, 1024, "master"));
        Assert.Equal(1, server.Finalized);
        Assert.Equal(0, server.Deleted);
        Assert.Equal(1, server.Released);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LostFinalizeResponse_VisibleFileIsReportedAsSuccess(bool timeout)
    {
        using var server = new UploadServer { LoseFinalizeResponse = true, ShowCommitted = true, Timeout = timeout };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        var api = new E2eeApiClient(http);
        await api.FinalizeNewFileAsync("vol", "file", E2eeCrypto.ComputeEncryptedLength(3, 1024), "lease", 1);
        Assert.Equal(1, server.Finalized);
    }

    [Fact]
    public async Task UnsupportedServer_IsRejectedBeforeUploadingContent()
    {
        using var server = new UploadServer { LegacyServer = true };
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        using var source = new MemoryStream(new byte[3]);
        await Assert.ThrowsAsync<InvalidOperationException>(() => transfer.UploadAsync("vol", "file", source, 3, 1024, "master"));
        Assert.Empty(server.UploadEpochHeaders);
        Assert.Equal(1, server.Deleted);
        Assert.Equal(1, server.Released);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task V7UploadChecksRootNamesAndForwardsCatalogRevision(bool v2)
    {
        using var server = new UploadServer();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        await using var crypto = new E2eeInterop(new FakeCrypto());
        var transfer = new CistaNAS.Wasm.Services.E2eeFileTransferService(new E2eeApiClient(http), crypto);
        async Task Upload(string name)
        {
            using var stream = new MemoryStream(new byte[3]);
            if (v2) await transfer.UploadV2Async("group__review", name, stream, 3, 1024,
                new E2eeV2KeyContext("volume", 1, Convert.ToBase64String(new byte[32])));
            else await transfer.UploadAsync("group__review", name, stream, 3, 1024, "master");
        }

        await Assert.ThrowsAsync<IOException>(() => Upload("EXISTING.bin"));
        Assert.Equal(0, server.Finalized);
        Assert.Equal(1, server.Deleted);
        await Upload("new.bin");
        Assert.Equal(1, server.Finalized);
        Assert.Equal(42L, server.FinalizeRevision);
    }

    private sealed class UploadServer : HttpMessageHandler
    {
        public long? FinalizeRevision;
        public bool Timeout;
        public bool LoseFinalizeResponse;
        public bool LegacyServer;
        public bool ShowCommitted;
        public List<string?> UploadEpochHeaders { get; } = [];
        public int Finalized, Deleted, Released;
        private async Task<HttpResponseMessage> RecordRevisionAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
            FinalizeRevision = body.GetProperty("expectedRevision").GetInt64();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            static Task<HttpResponseMessage> Json(object value) => Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(value) });
            if (path.EndsWith("/transport-key"))
                return ExchangeAsync();

            async Task<HttpResponseMessage> ExchangeAsync()
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                var body = await request.Content!.ReadFromJsonAsync<JsonElement>(ct);
                var publicKey = V7HybridKemProvider.DeserializePublicKey(body.GetProperty("publicKey").GetBytesFromBase64());
                var w = V7TransportKeyExchange.Encapsulate(publicKey, "review", 1, new byte[32]);
                return await Json(new { V7Constants.CryptoFormatVersion, GroupName = "review",
                    KeyEpoch = 1, CipherSuiteId = V7Constants.TransportCipherSuiteId, V7Constants.KeyExchangeSuiteId,
                    w.Sntrup761Ciphertext, w.FrodoKem1344ShakeCiphertext, w.Nonce, w.Ciphertext, w.Tag });
            }
            if (path.EndsWith("/group-key-info")) return Json(new { VolumeId = "volume" });
            if (path.EndsWith("/entries"))
                return Json(new { Revision = 42, Directories = Array.Empty<object>(),
                    Files = new[] { new { FileId = "previous", EncryptedName = "encrypted", KeyEpoch = 1 } } });
            if (path.EndsWith("/finalize"))
            {
                Finalized++;
                return RecordRevisionAsync(request, ct);
            }
            if (path.Contains("upload-chunk"))
                UploadEpochHeaders.Add(request.Headers.TryGetValues("X-Chunk-KeyEpoch", out var epochs) ? epochs.Single() : null);
            if (path.EndsWith("create-file") || path.EndsWith("/files") && request.Method == HttpMethod.Post)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Created)
                { Content = new StringContent(LegacyServer ? "{\"fileId\":\"file\",\"encryptedName\":\"name\",\"writeLeaseToken\":\"lease\"}" : "{\"fileId\":\"file\",\"encryptedName\":\"name\",\"writeLeaseToken\":\"lease\",\"uploadPending\":true}", System.Text.Encoding.UTF8, "application/json") });
            if (path.Contains("finalize-file"))
            {
                Finalized++;
                if (Timeout) throw new TaskCanceledException("Response timed out");
                if (LoseFinalizeResponse) throw new HttpRequestException("Response lost after commit");
            }
            if (ShowCommitted && request.Method == HttpMethod.Get && path.EndsWith("/files"))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent($"{{\"files\":[{{\"fileId\":\"file\",\"encryptedName\":\"name\",\"encryptedLength\":{E2eeCrypto.ComputeEncryptedLength(3, 1024)},\"chunkCount\":1}}]}}", System.Text.Encoding.UTF8, "application/json") });
            if (request.Method == HttpMethod.Delete)
            { if (path.EndsWith("write-lease")) Released++; else Deleted++; }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        }
    }

    private sealed class FakeCrypto : IJSRuntime, IJSObjectReference
    {
        public ValueTask<T> InvokeAsync<T>(string identifier, object?[]? args) => InvokeAsync<T>(identifier, default, args);
        public ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken ct, object?[]? args)
        {
            object? result = identifier switch
            {
                "import" => this,
                "decryptFilename" => "existing.bin",
                "encryptFilename" or "importKeyHandleFromB64" => "key",
                "deriveChaChaFileKey" => new byte[32],
                "generateFileSalt" => Convert.ToBase64String(new byte[16]),
                "generateFileKeyV2" => Convert.ToBase64String(new byte[32]),
                "unwrapFileKey" => Convert.ToBase64String(new byte[32]),
                "decryptChunk" or "decryptChunkV2" => Convert.ToBase64String(new byte[] { 7, 8, 9 }),
                "wrapFileKey" => JsonSerializer.SerializeToElement(new
                { nonce = Convert.ToBase64String(new byte[12]), ciphertext = Convert.ToBase64String(new byte[32]), tag = Convert.ToBase64String(new byte[16]) }),
                "encryptChunk" or "encryptChunkV2" => Convert.ToBase64String(new byte[Convert.FromBase64String((string)args![0]!).Length + E2eeCrypto.ChunkOverhead]),
                "clearKey" => default(T),
                _ => throw new InvalidOperationException(identifier)
            };
            return ValueTask.FromResult((T)result!);
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
