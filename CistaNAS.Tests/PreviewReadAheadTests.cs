using System.Net.Http.Headers;
using System.Net.Http.Json;
using CistaNAS.Client.Api;
using System.Net;
using CistaNAS.Client.Services;

namespace CistaNAS.Tests;

public sealed class PreviewReadAheadTests
{
    [Theory]
    [InlineData("clip.mp4")]
    [InlineData("paper.pdf")]
    [InlineData("picture.png")]
    [InlineData("notes.txt")]
    public async Task PreviewGroupsSmallRangesAndKeepsIfMatchAfterSeeking(string fileName)
    {
        using var handler = new StandardRangeHandler(fileName);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://unit.test") };
        using var preview = new RemoteFilePreviewService(new CistaNasApiClient(http), "docs", null);
        using var stream = await preview.OpenStreamAsync(fileName, default);
        var bytes = new byte[4096];
        await stream.ReadExactlyAsync(bytes);
        Assert.Equal(0, bytes[0]);
        await stream.ReadExactlyAsync(bytes);
        Assert.Equal(4096 % 251, bytes[0]);
        Assert.Equal(1, handler.RangeRequests);

        stream.Seek(400_000, SeekOrigin.Begin);
        await Assert.ThrowsAsync<IOException>(async () => await stream.ReadExactlyAsync(bytes));
        Assert.Equal(2, handler.RangeRequests);
        Assert.Equal(400_000, stream.Position);
    }

    private sealed class StandardRangeHandler(string fileName) : HttpMessageHandler
    {
        private const int Length = 500_000;
        public int RangeRequests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath == "/api/v1/files/docs/")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new { files = new[] {
                        new { name = fileName, length = Length, createdAt = DateTimeOffset.UnixEpoch, modifiedAt = DateTimeOffset.UnixEpoch } } })
                });
            RangeRequests++;
            var range = Assert.Single(request.Headers.Range!.Ranges);
            if (RangeRequests == 2)
            {
                Assert.Equal(400_000, range.From);
                Assert.Equal(((char)34 + "generation-one" + (char)34), Assert.Single(request.Headers.IfMatch).Tag);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.PreconditionFailed));
            }
            Assert.Empty(request.Headers.IfMatch);
            Assert.Equal(0, range.From);
            Assert.Equal(128 * 1024 - 1, range.To);
            byte[] bytes = Enumerable.Range(0, 128 * 1024).Select(i => (byte)(i % 251)).ToArray();
            var content = new ByteArrayContent(bytes);
            content.Headers.ContentRange = new ContentRangeHeaderValue(0, bytes.Length - 1, Length);
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = content };
            response.Headers.ETag = new EntityTagHeaderValue(((char)34 + "generation-one" + (char)34));
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task VideoReadAheadRevalidatesAfterAbsoluteTtlEvenWhenRecentlyRead()
    {
        var clock = new FakeClock();
        int requests = 0;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(500_000, (buffer, _, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            if (++requests == 2) throw new HttpRequestException("generation changed", null, HttpStatusCode.Conflict);
            buffer.Span.Fill(14);
            return ValueTask.FromResult(buffer.Length);
        }, null, default, readAheadBytes: 128 * 1024, readAheadLifetime: TimeSpan.FromSeconds(1), timeProvider: clock);
        byte[] b = new byte[4096];
        await stream.ReadExactlyAsync(b);
        clock.Advance(TimeSpan.FromMilliseconds(950));
        await stream.ReadExactlyAsync(b);
        Assert.Equal(1, requests);
        clock.Advance(TimeSpan.FromMilliseconds(60));
        var error = await Assert.ThrowsAsync<HttpRequestException>(async () => await stream.ReadExactlyAsync(b));
        Assert.Equal(HttpStatusCode.Conflict, error.StatusCode);
        Assert.Equal(2, requests);
        Assert.Equal(8192, stream.Position);
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("725", 725)]
    [InlineData("9000", 2000)]
    [InlineData("-1", 0)]
    [InlineData("invalid", 1000)]
    public void VideoReadAheadTtlIsConfigurableAndBounded(string setting, int expectedMs)
        => Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), RemoteFilePreviewService.VideoReadAheadLifetime(setting));

    private sealed class FakeClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan duration) => _ticks += duration.Ticks;
    }

    [Fact]
    public async Task VideoReadAheadCombinesSmallReadsAndNeverReusesDataAfterSeek()
    {
        var requests = new List<(long Offset, int Count)>();
        bool locked = false;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(500_000, (buffer, offset, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            if (locked) throw new HttpRequestException("volume locked", null, HttpStatusCode.Locked);
            requests.Add((offset, buffer.Length));
            for (int i = 0; i < buffer.Length; i++) buffer.Span[i] = (byte)((offset + i) % 251);
            return ValueTask.FromResult(buffer.Length);
        }, null, default, readAheadBytes: 128 * 1024);
        var small = new byte[4096];
        for (int i = 0; i < 32; i++)
        {
            await stream.ReadExactlyAsync(small);
            Assert.Equal((byte)((4096L * i) % 251), small[0]);
            Assert.Equal((byte)((4096L * i + 4095) % 251), small[^1]);
        }
        Assert.Equal((0L, 128 * 1024), Assert.Single(requests));

        stream.Seek(499_990, SeekOrigin.Begin);
        Assert.Equal(10, await stream.ReadAsync(small));
        Assert.Equal((499_990L, 10), requests[1]);
        Assert.Equal(0, await stream.ReadAsync(small));

        stream.Seek(1_000, SeekOrigin.Begin);
        await stream.ReadExactlyAsync(small);
        stream.DiscardReadAhead();
        locked = true;
        var failure = await Assert.ThrowsAsync<HttpRequestException>(async () => { await stream.ReadAsync(small); });
        Assert.Equal(HttpStatusCode.Locked, failure.StatusCode);
        Assert.Equal(5_096, stream.Position);
    }

    [Fact]
    public async Task SupersededSeekCancelsAnOldReadAndReturnsOnlyNewPositionBytes()
    {
        bool reached = false;
        using var stream = new RemoteFilePreviewService.PreviewRangeStream(1_000_000, async (buffer, offset, ct) =>
        {
            if (offset == 0) { reached = true; await Task.Delay(Timeout.InfiniteTimeSpan, ct); }
            buffer.Span.Fill(22);
            return buffer.Length;
        }, null, default, readAheadBytes: 128 * 1024);
        Task<int> oldRead = stream.ReadAsync(new byte[4096]).AsTask();
        Assert.True(reached);
        stream.Seek(300_000, SeekOrigin.Begin);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => { await oldRead.WaitAsync(TimeSpan.FromSeconds(3)); });
        var newRead = new byte[4096];
        await stream.ReadExactlyAsync(newRead);
        Assert.All(newRead, b => Assert.Equal(22, b));
        Assert.Equal(304_096, stream.Position);
    }
}
