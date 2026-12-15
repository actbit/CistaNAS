using System.Net;
using System.Net.Http.Headers;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Tests;

public sealed class AndroidStreamingWindowTests
{
    [Fact]
    public async Task AdjacentReadsReuseBoundedWindowAndLongSeekPreservesFileVersion()
    {
        byte[] source = new byte[2 * 1024 * 1024];
        new Random(42).NextBytes(source);
        using var handler = new RangeFixture(source);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://fixture.invalid/") };
        using var keys = new E2eeSession();
        using var content = new StreamingFileService(new CistaNasApiClient(http), keys).OpenServerFile(
            "vol", "clip.mp4", new FileMetadata { Name = "clip.mp4", Length = source.Length }, default);
        byte[] buffer = new byte[ReadOnlyFileContent.MaxReadBytes];
        foreach (int offset in new[] { 0, buffer.Length, 2 * buffer.Length, 1_400_000, 1_420_000, 0 })
        {
            Assert.Equal(buffer.Length, await content.ReadAsync(offset, buffer));
            Assert.Equal(source.AsSpan(offset, buffer.Length).ToArray(), buffer);
        }
        Assert.Equal(new long[] { 0, 1_400_000, 0 }, handler.Requests);
        handler.Changed = true;
        await Assert.ThrowsAnyAsync<IOException>(() => content.ReadAsync(900_000, buffer).AsTask());
        Assert.All(buffer, b => Assert.Equal(0, b));
    }

    private sealed class RangeFixture(byte[] bytes) : HttpMessageHandler
    {
        public List<long> Requests { get; } = [];
        public bool Changed { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var range = Assert.Single(request.Headers.Range!.Ranges);
            long start = range.From!.Value, end = range.To!.Value;
            Assert.InRange(end - start + 1, 1, 256 * 1024);
            if (Requests.Count > 0)
                Assert.Equal("\"initial\"", Assert.Single(request.Headers.IfMatch).Tag);
            Requests.Add(start);
            if (Changed) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.PreconditionFailed));
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent)
            {
                Content = new ByteArrayContent(bytes, (int)start, (int)(end - start + 1)),
            };
            response.Headers.ETag = new EntityTagHeaderValue("\"initial\"");
            response.Content.Headers.ContentRange = new ContentRangeHeaderValue(start, end, bytes.Length);
            return Task.FromResult(response);
        }
    }
}
