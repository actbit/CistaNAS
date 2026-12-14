using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class PlainSaveInterleavingTests
{
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(true, false)]
    public async Task ResizingAfterReadingPrefix_RespectsTheGenerationRead(bool chunked, bool concurrent)
    {
        await using var fixture = await Fixture.CreateAsync(chunked);
        byte[] original = Enumerable.Repeat((byte)1, 24).ToArray();
        await fixture.Files.UploadAsync(fixture.Name, "sample.bin", new MemoryStream(original), original.Length);
        using var transport = new LocalTransport(fixture.Files, fixture.Name) { SaveAnotherEditAfterFirstRead = concurrent };
        using var client = new HttpClient(transport) { BaseAddress = new Uri("https://synthetic.invalid") };
        using var fs = new CistaNasFileSystem(new CistaNasApiClient(client), fixture.Name);
        var state = new CistaNasFileSystem.PlainRangeWriteState(fs, "sample.bin", "sample.bin", 24);
        try
        {
            state.SetDeclaredSize(12);
            var error = Record.Exception(() => fs.UploadWriteState(state));
            if (!concurrent)
            {
                Assert.Null(error);
                Assert.False(state.HasPending);
                Assert.Equal(original[..12], await fixture.Download());
                return;
            }
            byte[] expected = (byte[])original.Clone();
            expected[1] = 7;
            Assert.Equal(expected, await fixture.Download());
            Assert.Equal(HttpStatusCode.PreconditionFailed, Assert.IsType<HttpRequestException>(error).StatusCode);
            Assert.True(state.HasPending);
            Assert.Throws<IOException>(() => fs.UploadWriteState(state));
            Assert.Equal(expected, await fixture.Download());
        }
        finally { state.Dispose(); }
    }

    private sealed class LocalTransport(FileService files, string volume) : HttpMessageHandler
    {
        public bool SaveAnotherEditAfterFirstRead { get; init; }
        private bool _read;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            const string name = "sample.bin";
            if (request.Method == HttpMethod.Get)
            {
                var dl = await files.DownloadAsync(volume, name, ct);
                var part = request.Headers.Range!.Ranges.Single();
                int count = checked((int)(part.To!.Value - part.From!.Value + 1));
                byte[] body = new byte[count];
                await using (var stream = dl.Stream)
                {
                    stream.Seek(part.From!.Value, SeekOrigin.Begin);
                    await stream.ReadExactlyAsync(body, ct);
                }
                if (!_read && SaveAnotherEditAfterFirstRead)
                    await files.PatchRangeAsync(volume, name, 1, new MemoryStream([7]), 1, ct);
                _read = true;
                var reply = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(body) };
                reply.Headers.ETag = EntityTagHeaderValue.Parse(dl.EntityTag!);
                reply.Content.Headers.ContentRange = new(part.From.Value, part.To.Value, dl.Length);
                return reply;
            }

            if (request.Method == HttpMethod.Put)
            {
                await using var body = await request.Content!.ReadAsStreamAsync(ct);
                try
                {
                    var replaced = await files.ReplaceIfUnchangedAsync(volume, name, body,
                        request.Content.Headers.ContentLength!.Value, request.Headers.IfMatch.Single().ToString(), ct);
                    return new(HttpStatusCode.OK) { Content = JsonContent.Create(replaced) };
                }
                catch (FileVersionConflictException) { return new(HttpStatusCode.PreconditionFailed); }
            }
            byte[] payload = await request.Content!.ReadAsByteArrayAsync(ct);
            var output = request.Method == HttpMethod.Post
                ? await files.UploadAsync(volume, name, new MemoryStream(payload), payload.Length, ct)
                : await files.PatchRangeAsync(volume, name, long.Parse(request.RequestUri!.Query["?offset=".Length..]),
                    new MemoryStream(payload), payload.Length, ct);
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(output) };
        }
    }

    private sealed class Fixture(IServiceProvider services, string root, string name) : IAsyncDisposable
    {
        public FileService Files { get; } = services.GetRequiredService<FileService>();
        public string Name { get; } = name;
        public static async Task<Fixture> CreateAsync(bool chunked)
        {
            var (services, root) = TestHelper.BuildTestServices(new VolumeOptions
            {
                ChunkStorage = chunked ? "auto" : "local", ServerChunkSize = 4096, SectorSize = 512,
                KdfIterations = 10000, KdfMemoryKiB = 8192, KdfTimeCost = 1, KdfParallelism = 1,
            }, new StorageOptions { Provider = chunked ? "s3" : "local" });
            string volume = "user-save-test-" + Guid.NewGuid().ToString("N");
            await services.GetRequiredService<VolumeService>().CreateAsync(volume, "testuser", "testpw", false);
            return new(services, root, volume);
        }
        public async Task<byte[]> Download()
        {
            var output = await Files.DownloadAsync(Name, "sample.bin");
            await using var stream = output.Stream;
            byte[] bytes = new byte[output.Length];
            await stream.ReadExactlyAsync(bytes);
            return bytes;
        }
        public async ValueTask DisposeAsync()
        {
            await services.GetRequiredService<VolumeService>().LockAsync(Name, "testuser");
            if (services is IAsyncDisposable disposable) await disposable.DisposeAsync();
            Directory.Delete(root, recursive: true);
        }
    }
}
