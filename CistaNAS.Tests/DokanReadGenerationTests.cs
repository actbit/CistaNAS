using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using DokanNet;

namespace CistaNAS.Tests;

public sealed class DokanReadGenerationTests
{
    [Fact]
    public void ExistingDokanReadNeverSwitchesGenerationAfterRefreshingListing()
    {
        byte[] master = RandomNumberGenerator.GetBytes(32);
        using var handler = new VersionedFixture(master);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1/") };
        using var fs = new CistaNasFileSystem(new CistaNasApiClient(http), master, "volume", VersionedFixture.ChunkSize);
        var oldHandle = new E2eeDiffAppendTests.StubFileInfo();
        var listing = new E2eeDiffAppendTests.StubFileInfo();
        var reopened = new E2eeDiffAppendTests.StubFileInfo();
        try
        {
            Assert.Equal(DokanResult.Success, Open(fs, oldHandle));
            var output = new byte[8];
            Assert.Equal(DokanResult.Success, fs.ReadFile(@"\movie.mp4", output, out int initial, 0, oldHandle));
            Assert.Equal(8, initial);
            Assert.All(output, b => Assert.Equal(0x11, b));

            handler.Generation = 2;
            Assert.Equal(DokanResult.Success, fs.FindFiles(@"\", out var entries, listing));
            Assert.Single(entries);
            var status = fs.ReadFile(@"\movie.mp4", output, out int late, VersionedFixture.ChunkSize, oldHandle);
            Assert.Equal(DokanResult.Unsuccessful, status);
            Assert.Equal(0, late);
            Assert.All(output, b => Assert.Equal(0, b));
            Assert.Contains(1L, handler.RejectedReads);
            Assert.DoesNotContain(2L, handler.AcceptedReads);

            Assert.Equal(DokanResult.Success, Open(fs, reopened));
            Assert.Equal(DokanResult.Success, fs.ReadFile(@"\movie.mp4", output, out int current, 0, reopened));
            Assert.Equal(8, current);
            Assert.All(output, b => Assert.Equal(0x22, b));
            Assert.Contains(2L, handler.AcceptedReads);
        }
        finally
        {
            fs.CloseFile(@"\movie.mp4", oldHandle);
            fs.CloseFile(@"\movie.mp4", reopened);
        }
    }

    private static NtStatus Open(CistaNasFileSystem fs, IDokanFileInfo handle)
        => fs.CreateFile(@"\movie.mp4", DokanNet.FileAccess.ReadData,
            FileShare.ReadWrite, FileMode.Open, FileOptions.None, FileAttributes.Normal, handle);

    private sealed class VersionedFixture : HttpMessageHandler
    {
        public const int ChunkSize = 4096;
        private readonly string _name;
        private readonly byte[][][] _chunks;
        public long Generation { get; set; } = 1;
        public List<long> AcceptedReads { get; } = [];
        public List<long> RejectedReads { get; } = [];

        public VersionedFixture(byte[] master)
        {
            _name = E2eeCrypto.EncryptFilename("movie.mp4", master);
            _chunks = [Make(master, 0x11), Make(master, 0x22)];
        }

        private static byte[][] Make(byte[] master, byte value)
        {
            byte[] salt = E2eeCrypto.GenerateFileSalt();
            byte[] key = E2eeCrypto.DeriveFileKey(master, salt);
            try
            {
                return [E2eeCrypto.EncryptChunk(Enumerable.Repeat(value, ChunkSize).ToArray(), key, 0, salt, isFirstChunk: true),
                    E2eeCrypto.EncryptChunk(Enumerable.Repeat(value, 8).ToArray(), key, 1, salt, isFirstChunk: false)];
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v1/e2ee/volume/files")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new {
                    files = new[] { new { fileId = "movie", encryptedName = _name, encryptedLength = _chunks[Generation-1].Sum(x => x.Length),
                        chunkCount = 2, contentGeneration = Generation, createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch } }
                }) });
            Assert.StartsWith("/api/v1/e2ee/volume/", path);
            string raw = Assert.Single(request.Headers.GetValues(E2eeTransferProtocol.ContentGenerationHeader));
            long asked = long.Parse(raw, System.Globalization.CultureInfo.InvariantCulture);
            if (asked != Generation)
            {
                RejectedReads.Add(asked);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict) {
                    Content = JsonContent.Create(new { code = E2eeTransferProtocol.ReadIntegrityChanged })
                });
            }
            AcceptedReads.Add(asked);
            int chunk = path.EndsWith("/0", StringComparison.Ordinal) ? 0 : 1;
            byte[] ciphertext = _chunks[Generation-1][chunk];
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) {
                Content = path.Contains("/chunk-hash/", StringComparison.Ordinal)
                    ? JsonContent.Create(new { hash = Convert.ToHexString(SHA256.HashData(ciphertext)), revision = 0 })
                    : new ByteArrayContent(ciphertext)
            });
        }
    }
}
