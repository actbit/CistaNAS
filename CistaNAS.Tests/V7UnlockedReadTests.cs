using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Tests;

public sealed class V7UnlockedReadTests
{
    [Fact]
    public async Task AndroidStreamingAndDownloadReuseUnlockedIdentityButVerifyEachRefill()
    {
        const string volume = "group__review", id = "volume", file = "file";
        byte[] plain = RandomNumberGenerator.GetBytes(8193);
        byte[] groupKey = E2eeV2.GenerateGroupKey(), fileKey = E2eeV2.GenerateFileKey(), salt = E2eeV2.GenerateFileSalt();
        var wrapped = E2eeV2.WrapFileKey(fileKey, groupKey, id, file, 1);
        byte[][] chunks = Enumerable.Range(0, 3).Select(i => E2eeV2.EncryptChunk(
            plain.AsSpan(i * 4096, Math.Min(4096, plain.Length - i * 4096)).ToArray(),
            fileKey, new E2eeChunkContext(id, file, i, 0, 1), i == 0, salt, true)).ToArray();
        using var state = new E2eeSession();
        state.StoreV2State(volume, id, new Dictionary<int, byte[]> { [1] = groupKey }, 4096);
        var entry = new E2eeFileEntry { FileId = file, EncryptedName = "clip", KeyEpoch = 1, ChunkCount = 3,
            ContentGeneration = 42, EncryptedLength = E2eeCrypto.ComputeEncryptedLength(plain.Length, 4096),
            WrappedFileKey = new WrappedAeadKey { Algorithm = "aes-256-gcm", Nonce = wrapped.Nonce,
                Ciphertext = wrapped.Ciphertext, Tag = wrapped.Tag } };
        using var server = new ReadFixture(chunks);
        using var http = new HttpClient(server) { BaseAddress = new Uri("https://fixture.invalid/") };
        var api = new CistaNasApiClient(http);
        var stream = new StreamingFileService(api, state);
        using var content = await stream.OpenE2eeFileAsync(volume, "clip.mp4", entry);
        Assert.Equal(new[] { 0 }, server.Reads);
        byte[] tail = [0], head = [0, 0];
        Assert.Equal(1, await content.ReadAsync(8192, tail));
        Assert.Equal(plain[^1], tail[0]);
        Assert.Equal(2, await content.ReadAsync(0, head));
        Assert.Equal(plain[..2], head);
        Assert.Equal(new[] { 0, 2, 0 }, server.Reads);
        Assert.Equal(0, server.IdentityLookups);
        Assert.Equal(3, server.ExchangeKeys.Count);
        Assert.Equal(3, server.ExchangeKeys.Distinct().Count());

        using var output = new MemoryStream();
        await new E2eeFileTransferService(api, state).DownloadAsync(volume, entry, output);
        Assert.Equal(plain, output.ToArray());
        Assert.Equal(0, server.IdentityLookups);
        Assert.Equal(9, server.ExchangeKeys.Count); // explicit download authenticates then writes in a second pass

        server.EnvelopeVolume = "recreated-volume";
        byte[] rejected = [255];
        await Assert.ThrowsAsync<InvalidDataException>(() => content.ReadAsync(4096, rejected).AsTask());
        Assert.Equal(0, rejected[0]);
        Assert.Equal(0, server.IdentityLookups); // do not silently rebind the open file

        server.EnvelopeVolume = id;
        await api.DownloadChunkAsync(volume, file, 0, contentGeneration: 42);
        Assert.Equal(1, server.IdentityLookups); // legacy callers still request authenticated metadata
    }

    [Fact]
    public async Task LegacyGroupStreamingPinsOneLookupAcrossLongSeeks()
    {
        const string volume = "group__review";
        byte[] plain = RandomNumberGenerator.GetBytes(8193);
        byte[] master = E2eeCrypto.GenerateMasterKey(), salt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(master, salt);
        byte[][] chunks = Enumerable.Range(0, 3).Select(i => E2eeCrypto.EncryptChunk(
            plain.AsSpan(i * 4096, Math.Min(4096, plain.Length - i * 4096)).ToArray(),
            fileKey, i, salt, i == 0, algorithm: E2eeCrypto.ChunkAlgorithm(true))).ToArray();
        using var state = new E2eeSession();
        state.StoreKey(volume, master, 4096);
        using var server = new ReadFixture(chunks);
        using var http = new HttpClient(server) { BaseAddress = new Uri("https://fixture.invalid/") };
        var entry = new E2eeFileEntry { FileId = "file", EncryptedName = "clip", ChunkCount = 3,
            ContentGeneration = 42, EncryptedLength = E2eeCrypto.ComputeEncryptedLength(plain.Length, 4096) };
        using var content = await new StreamingFileService(new CistaNasApiClient(http), state)
            .OpenE2eeFileAsync(volume, "clip.mp4", entry);
        byte[] buffer = [0];
        foreach (int offset in new[] { 8192, 0, 4096 })
        {
            Assert.Equal(1, await content.ReadAsync(offset, buffer));
            Assert.Equal(plain[offset], buffer[0]);
        }
        Assert.Equal(new[] { 0, 2, 0, 1 }, server.Reads);
        Assert.Equal(1, server.IdentityLookups);
        Assert.Equal(4, server.ExchangeKeys.Distinct().Count());
    }

    private sealed class ReadFixture(byte[][] chunks) : HttpMessageHandler
    {
        public string EnvelopeVolume = "volume";
        public int IdentityLookups;
        public List<int> Reads { get; } = [];
        public List<string> ExchangeKeys { get; } = [];
        private readonly byte[] _transport = new byte[32];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string path = request.RequestUri!.AbsolutePath;
            Assert.StartsWith("/api/v7/groups/review/", path);
            if (path.EndsWith("/group-key-info", StringComparison.Ordinal))
            {
                IdentityLookups++;
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { volumeId = "volume" }) };
            }
            if (path.EndsWith("/transport-key", StringComparison.Ordinal))
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                var body = await request.Content!.ReadFromJsonAsync<System.Text.Json.JsonElement>(ct);
                byte[] raw = body.GetProperty("publicKey").GetBytesFromBase64();
                ExchangeKeys.Add(Convert.ToBase64String(raw));
                var pub = V7HybridKemProvider.DeserializePublicKey(raw);
                var w = V7TransportKeyExchange.Encapsulate(pub, "review", 1, _transport);
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { V7Constants.CryptoFormatVersion,
                    GroupName = "review", KeyEpoch = 1, CipherSuiteId = V7Constants.TransportCipherSuiteId,
                    V7Constants.KeyExchangeSuiteId, w.Sntrup761Ciphertext, w.FrodoKem1344ShakeCiphertext,
                    w.Nonce, w.Ciphertext, w.Tag }) };
            }
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("42", Assert.Single(request.Headers.GetValues(V7TransferProtocol.ContentGenerationHeader)));
            Assert.Equal("1", Assert.Single(request.Headers.GetValues(V7TransferProtocol.EpochHeader)));
            Assert.StartsWith("/api/v7/groups/review/files/file/chunks/", path);
            int i = int.Parse(path.Split('/')[^1], System.Globalization.CultureInfo.InvariantCulture);
            Reads.Add(i);
            byte[] bodyChunk = V7TransportChunkCrypto.Encrypt(
                new("review", EnvelopeVolume, "file", i, 0, 1, 1, chunks[i].Length),
                _transport, chunks[i], V7Direction.Download);
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent(bodyChunk) };
        }
    }
}
